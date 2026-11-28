import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import ollama
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

# Explicitly load schemas.py from the Security Memory folder (avoids name collision)
_MEM_DIR = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("memory_schemas", _MEM_DIR / "schemas.py")
_mem_schemas = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mem_schemas)

FindingItem = _mem_schemas.FindingItem
RemediationRecord = _mem_schemas.RemediationRecord
AgentToolStep = _mem_schemas.AgentToolStep
MemoryProposalItem = _mem_schemas.MemoryProposalItem
ReviewRequirementItem = _mem_schemas.ReviewRequirementItem
MemoryAgentOutput = _mem_schemas.MemoryAgentOutput

# GMT+3 Timezone definition
GMT_PLUS_3 = timezone(timedelta(hours=3))

# Bounded agent & matching constants
MATCH_THRESHOLD = 0.65
PARTIAL_THRESHOLD = 0.45
CWE_CONFLICT_SCORE_CAP = 0.30
MAX_AGENT_STEPS = 5

VALID_MATCH_DECISIONS = {
    "REUSE_VERIFIED_FIX",
    "PARTIAL_MATCH_REVIEW",
    "NO_MATCH_NEW_CANDIDATE",
    "NO_MATCH",
}

DEFAULT_SECRET_KEYS = ("password", "secret", "token", "apikey", "api_key", "access_token")


def _norm_id(value: Optional[str]) -> str:
    """Normalizes CWE/CVE identifiers; treats None, empty strings, and N/A as empty."""
    if not value:
        return ""
    cleaned = str(value).strip().upper()
    if cleaned in {"N/A", "NA", "NONE", "NULL", "UNKNOWN"}:
        return ""
    return cleaned


def _summarize_result(result: Dict[str, Any], max_len: int = 240) -> str:
    text = json.dumps(result, ensure_ascii=False)
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _extract_message_fields(response: Any) -> Tuple[Any, str, List[Any]]:
    """Extracts (raw_message, content, tool_calls) from Ollama ChatResponse objects or dicts."""
    msg = response.get("message") if isinstance(response, dict) else getattr(response, "message", None)
    if msg is None:
        return None, "", []
    if isinstance(msg, dict):
        content = msg.get("content") or ""
        tool_calls = msg.get("tool_calls") or []
    else:
        content = getattr(msg, "content", None) or ""
        tool_calls = getattr(msg, "tool_calls", None) or []
    return msg, content, list(tool_calls)


def _extract_tool_call(tc: Any) -> Tuple[str, Dict[str, Any]]:
    """Extracts (tool_name, arguments_dict) from an Ollama ToolCall object or dict."""
    if isinstance(tc, dict):
        fn = tc.get("function", {}) or {}
        fn_name = fn.get("name", "")
        raw_args = fn.get("arguments", {})
    else:
        fn = getattr(tc, "function", None)
        fn_name = getattr(fn, "name", "") if fn else ""
        raw_args = getattr(fn, "arguments", {}) if fn else {}

    if isinstance(raw_args, str):
        try:
            fn_args = json.loads(raw_args)
        except json.JSONDecodeError:
            fn_args = {}
    elif isinstance(raw_args, dict):
        fn_args = dict(raw_args)
    else:
        fn_args = {}

    return str(fn_name), fn_args


class SecurityMemoryAgent:
    """Bounded tool-calling Security Memory & Reliable Improvement Agent."""

    def __init__(self, db_path: str = "memory_db.json", model_name: str = "llama3.1:8b"):
        self.db_path = Path(db_path)
        self.model_name = model_name
        self.history_db = self._load_db()

    def _load_db(self) -> List[Dict[str, Any]]:
        if not self.db_path.exists():
            return []
        with open(self.db_path, "r", encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def redact_sensitive_data(text: str, extra_patterns: Optional[List[str]] = None) -> str:
        """Deterministically redacts credentials, Bearer tokens, JWTs, and IPv4 addresses."""
        if not text:
            return text

        redacted = text
        # 1. Redact HTTP Bearer tokens before generic key-value matching
        redacted = re.sub(
            r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/-]+=*",
            r"\1 [REDACTED]",
            redacted,
        )

        # 2. Collect strict key=value / key:value patterns (never matching plain whitespace prose)
        redact_eyj_prefix = False
        seen_keys = set()
        key_patterns: List[str] = []

        for key in list(DEFAULT_SECRET_KEYS) + list(extra_patterns or []):
            cleaned = str(key).strip()
            if not cleaned:
                continue
            low = cleaned.lower()
            if low == "eyj":
                redact_eyj_prefix = True
                continue
            if low not in seen_keys:
                seen_keys.add(low)
                key_patterns.append(cleaned)

        for pat in key_patterns:
            redacted = re.sub(
                rf"(?i)\b({re.escape(pat)}[A-Za-z0-9_-]*)\s*[:=]\s*['\"]?[^\s'\",;]+['\"]?",
                r"\1=[REDACTED]",
                redacted,
            )

        # 3. Redact standalone JWTs (3-segment, and header/partial eyJ tokens when requested)
        redacted = re.sub(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
            "[REDACTED_JWT]",
            redacted,
        )
        if redact_eyj_prefix:
            redacted = re.sub(
                r"\beyJ[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)*\b",
                "[REDACTED_JWT]",
                redacted,
            )

        # 4. Redact IPv4 addresses
        redacted = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED_IP]", redacted)
        return redacted

    @staticmethod
    def check_version_applicability(finding_version: str, version_pattern: str) -> Dict[str, Any]:
        """Checks whether a finding's version satisfies a historical case's version pattern."""
        f_ver_raw = (finding_version or "").strip()
        pattern_raw = (version_pattern or "").strip()

        if not f_ver_raw or _norm_id(f_ver_raw) == "" or not pattern_raw or _norm_id(pattern_raw) == "":
            return {
                "compatible": None,
                "finding_version": finding_version,
                "version_pattern": version_pattern,
                "reason": "Missing version or version pattern; manual verification required.",
            }

        try:
            parsed_ver = Version(f_ver_raw)
        except InvalidVersion:
            return {
                "compatible": None,
                "finding_version": finding_version,
                "version_pattern": version_pattern,
                "reason": f"Unparseable finding version '{f_ver_raw}'.",
            }

        # Normalize common wildcard forms like '10.x', '10.*', '4.18.x'
        normalized_spec = pattern_raw
        major_wildcard = re.fullmatch(r"(\d+)\.[xX*]", normalized_spec)
        minor_wildcard = re.fullmatch(r"(\d+)\.(\d+)\.[xX*]", normalized_spec)
        if major_wildcard:
            major = int(major_wildcard.group(1))
            normalized_spec = f">={major}.0,<{major + 1}.0"
        elif minor_wildcard:
            major = int(minor_wildcard.group(1))
            minor = int(minor_wildcard.group(2))
            normalized_spec = f">={major}.{minor}.0,<{major}.{minor + 1}.0"
        else:
            # Convert space-separated range constraints (e.g. '>=4.17.0 <4.19.2') into comma-separated
            normalized_spec = re.sub(r"\s*,\s*", ",", normalized_spec)
            normalized_spec = re.sub(r"(?<=[^\s,])\s+(?=[<>=!~])", ",", normalized_spec)
            if not re.match(r"^[<>=!~]", normalized_spec):
                try:
                    Version(normalized_spec)
                    normalized_spec = f"=={normalized_spec}"
                except InvalidVersion:
                    pass

        try:
            spec = SpecifierSet(normalized_spec)
            is_match = parsed_ver in spec
            return {
                "compatible": is_match,
                "finding_version": f_ver_raw,
                "version_pattern": pattern_raw,
                "reason": (
                    f"Version {f_ver_raw} satisfies constraint '{pattern_raw}'."
                    if is_match
                    else f"Version {f_ver_raw} does NOT satisfy constraint '{pattern_raw}'."
                ),
            }
        except InvalidSpecifier:
            return {
                "compatible": None,
                "finding_version": f_ver_raw,
                "version_pattern": pattern_raw,
                "reason": f"Unparseable version constraint '{pattern_raw}'.",
            }

    def evaluate_case_match(
        self,
        finding: FindingItem,
        historical_case: Dict[str, Any],
        approved_ids: Optional[Set[str]] = None,
    ) -> Dict[str, Any]:
        """
        Computes a transparent 60% deterministic (CWE/CVE/Technology) + 40% TF-IDF score.
        Blocks CWE conflicts from crossing the match threshold and avoids fake score boosts.
        """
        f_cwe = _norm_id(finding.cwe_id)
        h_cwe = _norm_id(historical_case.get("cwe_id"))
        f_cve = _norm_id(finding.cve_id)
        h_cve = _norm_id(historical_case.get("cve_id"))

        cwe_match = bool(f_cwe and h_cwe and f_cwe == h_cwe)
        cwe_conflict = bool(f_cwe and h_cwe and f_cwe != h_cwe)
        cve_match = bool(f_cve and h_cve and f_cve == h_cve)

        f_tech = set(re.findall(r"[a-z0-9]+", (finding.technology or "").lower()))
        h_tech = set(re.findall(r"[a-z0-9]+", str(historical_case.get("technology", "")).lower()))
        union_tech = f_tech | h_tech
        tech_overlap = (len(f_tech & h_tech) / len(union_tech)) if union_tech else 0.0

        # Deterministic 60% allocation
        either_has_cve = bool(f_cve or h_cve)
        if either_has_cve:
            det_score = (
                (0.35 if cwe_match else 0.0)
                + (0.10 if cve_match else 0.0)
                + (0.15 * tech_overlap)
            )
        else:
            det_score = (0.40 if cwe_match else 0.0) + (0.20 * tech_overlap)

        # Semantic TF-IDF 40% allocation
        corpus = [
            f"{finding.title} {finding.affected_asset} {finding.technology} {finding.evidence}",
            (
                f"{historical_case.get('vuln_title', '')} "
                f"{historical_case.get('endpoint_pattern', '')} "
                f"{historical_case.get('technology', '')} "
                f"{historical_case.get('proof_method', '')}"
            ),
        ]
        try:
            vectorizer = TfidfVectorizer().fit_transform(corpus)
            text_sim = float(cosine_similarity(vectorizer[0:1], vectorizer[1:2])[0][0])
        except ValueError:
            text_sim = 0.0

        raw_score = det_score + (0.40 * text_sim)
        if cwe_conflict:
            raw_score = min(raw_score, CWE_CONFLICT_SCORE_CAP)

        score = round(min(max(raw_score, 0.0), 0.99), 4)
        case_id = historical_case.get("case_id", "")

        return {
            "case_id": case_id,
            "vuln_title": historical_case.get("vuln_title", ""),
            "cwe_id": historical_case.get("cwe_id", "N/A"),
            "cve_id": historical_case.get("cve_id", "N/A"),
            "technology": historical_case.get("technology", ""),
            "version_pattern": historical_case.get("version_pattern", ""),
            "score": score,
            "cwe_match": cwe_match,
            "cwe_conflict": cwe_conflict,
            "cve_match": cve_match,
            "tech_overlap": round(tech_overlap, 4),
            "tfidf_similarity": round(text_sim, 4),
            "meets_match_threshold": (not cwe_conflict) and score >= MATCH_THRESHOLD,
            "meets_partial_threshold": (not cwe_conflict) and score >= PARTIAL_THRESHOLD,
            "is_approved_ref": case_id in (approved_ids or set()),
        }

    def compute_hybrid_similarity(self, finding: FindingItem, historical_case: Dict[str, Any]) -> float:
        """Returns hybrid similarity score (60% deterministic CWE/CVE/Tech + 40% TF-IDF)."""
        return self.evaluate_case_match(finding, historical_case)["score"]

    @staticmethod
    def _build_tool_schemas() -> List[Dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "search_memory_db",
                    "description": (
                        "Search historical security memory cases using deterministic CWE/CVE/Tech matching "
                        "and TF-IDF semantic similarity."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "cwe_id": {"type": "string", "description": "CWE ID such as CWE-89 or N/A"},
                            "technology": {"type": "string", "description": "Technology stack of the finding"},
                            "query_text": {"type": "string", "description": "Short description or title of the finding"},
                            "cve_id": {"type": "string", "description": "CVE ID if available, otherwise N/A"},
                        },
                        "required": ["cwe_id", "technology", "query_text"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_historical_case_details",
                    "description": "Retrieve the full historical case record, proof method, and verified solution by case_id.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "case_id": {"type": "string", "description": "Historical case ID, e.g., MEM-2026-001"},
                        },
                        "required": ["case_id"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "check_version_applicability",
                    "description": "Verify whether the finding's software version satisfies a historical case's version_pattern.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding_version": {"type": "string", "description": "Version observed in the finding"},
                            "version_pattern": {"type": "string", "description": "Version pattern from historical case"},
                        },
                        "required": ["finding_version", "version_pattern"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "submit_memory_proposal",
                    "description": (
                        "Finalize and validate the memory proposal for the finding. "
                        "Use NO_MATCH or NO_MATCH_NEW_CANDIDATE with matched_historical_case_id=null when no valid match exists."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "match_decision": {
                                "type": "string",
                                "enum": list(VALID_MATCH_DECISIONS),
                            },
                            "matched_historical_case_id": {
                                "type": ["string", "null"],
                                "description": "Matched case_id or null if no match",
                            },
                            "applicability_conditions": {"type": "string"},
                            "reviewed_proof_method": {"type": "string"},
                            "historical_solution_reused": {"type": "string"},
                            "repair_context": {"type": "string"},
                            "reasoning_trace": {"type": "string"},
                        },
                        "required": [
                            "match_decision",
                            "matched_historical_case_id",
                            "applicability_conditions",
                            "reviewed_proof_method",
                            "historical_solution_reused",
                            "repair_context",
                            "reasoning_trace",
                        ],
                    },
                },
            },
        ]

    @staticmethod
    def _select_best_candidate(candidates: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        non_conflicting = [c for c in candidates if not c["cwe_conflict"]]
        if not non_conflicting:
            return None
        non_conflicting.sort(
            key=lambda c: (c["score"], 1 if c["is_approved_ref"] else 0),
            reverse=True,
        )
        return non_conflicting[0]

    def _deterministic_fallback_for_finding(
        self,
        idx: int,
        finding: FindingItem,
        rem: Optional[RemediationRecord],
        approved_ids: Set[str],
        redacted_ev: str,
        fallback_reason: str,
        prior_trace: Optional[List[AgentToolStep]] = None,
    ) -> MemoryProposalItem:
        case_by_id = {c.get("case_id"): c for c in self.history_db if c.get("case_id")}
        tool_trace = list(prior_trace or [])
        step_counter = len(tool_trace)

        def record_step(name: str, args: Dict[str, Any], result: Dict[str, Any]) -> None:
            nonlocal step_counter
            step_counter += 1
            tool_trace.append(
                AgentToolStep(
                    step=step_counter,
                    tool_name=name,
                    arguments=args,
                    result_summary=_summarize_result(result),
                )
            )

        candidates = [
            self.evaluate_case_match(finding, case, approved_ids)
            for case in self.history_db
        ]
        candidates.sort(
            key=lambda c: (c["score"], 1 if c["is_approved_ref"] else 0),
            reverse=True,
        )

        if not tool_trace:
            record_step(
                "search_memory_db",
                {
                    "cwe_id": finding.cwe_id or "N/A",
                    "technology": finding.technology,
                    "query_text": finding.title,
                    "cve_id": finding.cve_id or "N/A",
                },
                {
                    "candidates_count": len(candidates),
                    "top_score": candidates[0]["score"] if candidates else 0.0,
                    "top_cwe_conflict": candidates[0]["cwe_conflict"] if candidates else False,
                },
            )

        best = self._select_best_candidate(candidates)
        version_compatible: Optional[bool] = None

        if best and best["score"] >= MATCH_THRESHOLD:
            match_decision = "REUSE_VERIFIED_FIX"
        elif best and best["score"] >= PARTIAL_THRESHOLD:
            match_decision = "PARTIAL_MATCH_REVIEW"
        elif rem and (
            "verified" in rem.retest_result.lower() or "approved" in rem.decision.lower()
        ):
            match_decision = "NO_MATCH_NEW_CANDIDATE"
            best = None
        else:
            match_decision = "NO_MATCH"
            best = None

        if best is not None:
            case = case_by_id[best["case_id"]]
            if not any(s.tool_name == "get_historical_case_details" for s in tool_trace):
                record_step(
                    "get_historical_case_details",
                    {"case_id": best["case_id"]},
                    {"case_id": best["case_id"], "cwe_id": case.get("cwe_id")},
                )

            ver_res = self.check_version_applicability(
                finding.version, case.get("version_pattern", "")
            )
            version_compatible = ver_res["compatible"]
            if not any(s.tool_name == "check_version_applicability" for s in tool_trace):
                record_step(
                    "check_version_applicability",
                    {
                        "finding_version": finding.version,
                        "version_pattern": case.get("version_pattern", ""),
                    },
                    ver_res,
                )

            matched_case_id: Optional[str] = best["case_id"]
            similarity_confidence = round(best["score"], 4)
            applicability_conditions = (
                f"Applies to {case.get('technology')} ({case.get('version_pattern')}) "
                f"on endpoint {case.get('endpoint_pattern')}; "
                f"finding version {finding.version}: {ver_res['reason']}"
            )
            reviewed_proof_method = case.get("proof_method", "Verified via safe PoC replay")
            historical_solution_reused = case.get("historical_solution_applied", "N/A")
            repair_context = (
                f"Matched historical case {matched_case_id}; "
                f"current retest: {rem.retest_result if rem else 'Pending'}"
            )
            reasoning_trace = (
                f"Hybrid similarity match with {matched_case_id} "
                f"({similarity_confidence * 100:.1f}% confidence, CWE match={best['cwe_match']}, "
                f"decision={match_decision}). Fallback reason: {fallback_reason}"
            )
        else:
            matched_case_id = None
            similarity_confidence = 0.0
            top_cand = candidates[0] if candidates else None
            if top_cand and top_cand["cwe_conflict"]:
                mismatch_detail = (
                    f"Top candidate {top_cand['case_id']} ({top_cand['cwe_id']}) rejected due to "
                    f"CWE conflict with finding ({finding.cwe_id or 'N/A'}) and low score ({top_cand['score']})."
                )
            elif top_cand:
                mismatch_detail = (
                    f"Top candidate {top_cand['case_id']} scored {top_cand['score']} "
                    f"below PARTIAL_THRESHOLD ({PARTIAL_THRESHOLD})."
                )
            else:
                mismatch_detail = "Memory database contains no historical cases."

            applicability_conditions = (
                f"No verified historical memory match for {finding.cwe_id or 'N/A'} "
                f"on {finding.technology} ({finding.version}) at {finding.affected_asset}."
            )
            reviewed_proof_method = (
                "No prior historical proof method reused; requires verification tailored to this CWE."
            )
            historical_solution_reused = (
                rem.proposed_fix
                if rem
                else "No prior historical solution reused; requires new remediation design."
            )
            if match_decision == "NO_MATCH_NEW_CANDIDATE" and rem:
                repair_context = (
                    f"Candidate for new memory entry pending human review; retest: {rem.retest_result}"
                )
            elif rem:
                repair_context = f"Current remediation status: {rem.retest_result}"
            else:
                repair_context = "No repair attempted yet; human triage required."

            reasoning_trace = (
                f"No reusable memory match ({match_decision}): {mismatch_detail} "
                f"Fallback reason: {fallback_reason}"
            )

        record_step(
            "submit_memory_proposal",
            {
                "match_decision": match_decision,
                "matched_historical_case_id": matched_case_id,
            },
            {"accepted": True, "mode": "DETERMINISTIC_FALLBACK"},
        )

        return MemoryProposalItem(
            proposal_id=f"PROP-2026-{idx:03d}",
            source_finding_id=finding.finding_id,
            matched_historical_case_id=matched_case_id,
            match_decision=match_decision,
            similarity_confidence=similarity_confidence,
            version_compatible=version_compatible,
            applicability_conditions=applicability_conditions,
            reviewed_proof_method=reviewed_proof_method,
            historical_solution_reused=historical_solution_reused,
            repair_context=repair_context,
            redacted_evidence=redacted_ev,
            reasoning_trace=reasoning_trace,
            execution_mode="DETERMINISTIC_FALLBACK",
            agent_tool_trace=tool_trace,
        )

    def _run_agent_loop_for_finding(
        self,
        idx: int,
        finding: FindingItem,
        rem: Optional[RemediationRecord],
        approved_ids: Set[str],
    ) -> MemoryProposalItem:
        redacted_ev = self.redact_sensitive_data(finding.evidence)
        case_by_id = {c.get("case_id"): c for c in self.history_db if c.get("case_id")}
        tool_trace: List[AgentToolStep] = []
        submitted: Optional[Dict[str, Any]] = None

        def tool_search_memory_db(
            cwe_id: str = "N/A",
            technology: str = "",
            query_text: str = "",
            cve_id: str = "N/A",
        ) -> Dict[str, Any]:
            search_finding = FindingItem(
                finding_id=finding.finding_id,
                title=query_text or finding.title,
                cve_id=cve_id or finding.cve_id,
                cwe_id=cwe_id or finding.cwe_id,
                technology=technology or finding.technology,
                version=finding.version,
                affected_asset=finding.affected_asset,
                status=finding.status,
                evidence=finding.evidence,
                impact=finding.impact,
            )
            results = [
                self.evaluate_case_match(search_finding, case, approved_ids)
                for case in self.history_db
            ]
            results.sort(
                key=lambda r: (r["score"], 1 if r["is_approved_ref"] else 0),
                reverse=True,
            )
            return {
                "match_threshold": MATCH_THRESHOLD,
                "partial_threshold": PARTIAL_THRESHOLD,
                "candidates": results[:5],
            }

        def tool_get_historical_case_details(case_id: str = "") -> Dict[str, Any]:
            case = case_by_id.get(case_id)
            if not case:
                return {"error": f"Case '{case_id}' not found in memory_db.json."}
            return dict(case)

        def tool_check_version_applicability(
            finding_version: str = "",
            version_pattern: str = "",
        ) -> Dict[str, Any]:
            return self.check_version_applicability(
                finding_version or finding.version,
                version_pattern,
            )

        def tool_submit_memory_proposal(
            match_decision: str = "NO_MATCH",
            matched_historical_case_id: Optional[str] = None,
            applicability_conditions: str = "",
            reviewed_proof_method: str = "",
            historical_solution_reused: str = "",
            repair_context: str = "",
            reasoning_trace: str = "",
        ) -> Dict[str, Any]:
            nonlocal submitted
            if match_decision not in VALID_MATCH_DECISIONS:
                return {
                    "accepted": False,
                    "error": f"Invalid match_decision '{match_decision}'. Must be one of {sorted(VALID_MATCH_DECISIONS)}.",
                }

            computed_score = 0.0
            version_compatible: Optional[bool] = None

            if match_decision in {"REUSE_VERIFIED_FIX", "PARTIAL_MATCH_REVIEW"}:
                if not matched_historical_case_id or matched_historical_case_id not in case_by_id:
                    return {
                        "accepted": False,
                        "error": (
                            f"Invalid matched_historical_case_id '{matched_historical_case_id}'. "
                            "Provide a valid case_id from search_memory_db or submit NO_MATCH."
                        ),
                    }
                case = case_by_id[matched_historical_case_id]
                eval_res = self.evaluate_case_match(finding, case, approved_ids)
                if eval_res["cwe_conflict"]:
                    return {
                        "accepted": False,
                        "error": (
                            f"Guardrail blocked match: CWE conflict between finding ({finding.cwe_id}) "
                            f"and {matched_historical_case_id} ({case.get('cwe_id')}). "
                            "Submit NO_MATCH or NO_MATCH_NEW_CANDIDATE with matched_historical_case_id=null."
                        ),
                    }
                if match_decision == "REUSE_VERIFIED_FIX" and eval_res["score"] < MATCH_THRESHOLD:
                    suggested = (
                        "PARTIAL_MATCH_REVIEW"
                        if eval_res["score"] >= PARTIAL_THRESHOLD
                        else "NO_MATCH"
                    )
                    return {
                        "accepted": False,
                        "error": (
                            f"Guardrail blocked REUSE_VERIFIED_FIX: score {eval_res['score']} is below "
                            f"MATCH_THRESHOLD ({MATCH_THRESHOLD}). Resubmit with {suggested}."
                        ),
                    }
                if match_decision == "PARTIAL_MATCH_REVIEW" and eval_res["score"] < PARTIAL_THRESHOLD:
                    return {
                        "accepted": False,
                        "error": (
                            f"Guardrail blocked PARTIAL_MATCH_REVIEW: score {eval_res['score']} is below "
                            f"PARTIAL_THRESHOLD ({PARTIAL_THRESHOLD}). Resubmit with NO_MATCH and matched_historical_case_id=null."
                        ),
                    }

                computed_score = round(eval_res["score"], 4)
                version_compatible = self.check_version_applicability(
                    finding.version, case.get("version_pattern", "")
                )["compatible"]
            else:
                matched_historical_case_id = None

            submitted = {
                "match_decision": match_decision,
                "matched_historical_case_id": matched_historical_case_id,
                "similarity_confidence": computed_score,
                "version_compatible": version_compatible,
                "applicability_conditions": applicability_conditions
                or f"{finding.technology} {finding.version} on {finding.affected_asset}",
                "reviewed_proof_method": reviewed_proof_method
                or "Requires targeted verification for this vulnerability class.",
                "historical_solution_reused": historical_solution_reused
                or "No prior historical solution reused.",
                "repair_context": repair_context
                or (rem.retest_result if rem else "Pending triage"),
                "reasoning_trace": reasoning_trace
                or f"Evaluated via bounded Security Memory tool loop ({match_decision}).",
            }
            return {
                "accepted": True,
                "match_decision": match_decision,
                "matched_historical_case_id": matched_case_id_or_none(matched_historical_case_id),
            }

        def matched_case_id_or_none(val: Optional[str]) -> Optional[str]:
            return val if val else None

        tool_dispatch = {
            "search_memory_db": tool_search_memory_db,
            "get_historical_case_details": tool_get_historical_case_details,
            "check_version_applicability": tool_check_version_applicability,
            "submit_memory_proposal": tool_submit_memory_proposal,
        }
        tool_schemas = self._build_tool_schemas()

        system_prompt = (
            "You are the SentinelX Security Memory & Reliable Improvement Agent (Owner: Bakry).\n"
            "You operate in a strict, bounded read-only tool-calling workflow to evaluate whether an incoming "
            "vulnerability finding matches a verified historical case in memory_db.json.\n"
            "Workflow rules:\n"
            "1. Always call search_memory_db first.\n"
            "2. If a candidate has cwe_conflict=false and score >= partial_threshold, inspect it with "
            "get_historical_case_details and check compatibility with check_version_applicability.\n"
            "3. NEVER force a match if cwe_conflict=true or score < partial_threshold. In that case submit "
            "NO_MATCH (or NO_MATCH_NEW_CANDIDATE if the finding already has a verified remediation) with "
            "matched_historical_case_id=null.\n"
            "4. You must finish by calling submit_memory_proposal within the step limit. "
            "Never modify memory_db.json or claim auto-promotion."
        )

        user_prompt = (
            f"Analyze finding {finding.finding_id} and submit a verified memory proposal:\n"
            f"- Title: {finding.title}\n"
            f"- CWE: {finding.cwe_id or 'N/A'} | CVE: {finding.cve_id or 'N/A'}\n"
            f"- Technology/Version: {finding.technology} ({finding.version})\n"
            f"- Asset: {finding.affected_asset} | Status: {finding.status}\n"
            f"- Redacted Evidence: {redacted_ev}\n"
            f"- Current Remediation: {rem.model_dump() if rem else 'None recorded'}\n"
            f"- Approved Memory Refs: {sorted(approved_ids) if approved_ids else 'None'}"
        )

        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        try:
            for step_num in range(1, MAX_AGENT_STEPS + 1):
                response = ollama.chat(
                    model=self.model_name,
                    messages=messages,
                    tools=tool_schemas,
                    options={"temperature": 0.0},
                )
                raw_msg, text_content, tool_calls = _extract_message_fields(response)
                if raw_msg is not None:
                    msg_dict = (
                        raw_msg.model_dump(exclude_none=True)
                        if hasattr(raw_msg, "model_dump")
                        else raw_msg
                    )
                    messages.append(msg_dict)

                if not tool_calls:
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Do not answer in prose alone. Invoke a tool now, or call "
                                "submit_memory_proposal to finalize your decision."
                            ),
                        }
                    )
                    continue

                for tc in tool_calls:
                    fn_name, fn_args = _extract_tool_call(tc)
                    if fn_name not in tool_dispatch:
                        tool_result: Dict[str, Any] = {
                            "error": f"Unknown tool '{fn_name}'. Allowed tools: {sorted(tool_dispatch)}."
                        }
                    else:
                        try:
                            tool_result = tool_dispatch[fn_name](**fn_args)
                        except TypeError as arg_err:
                            tool_result = {
                                "error": f"Invalid arguments for '{fn_name}': {arg_err}"
                            }

                    tool_trace.append(
                        AgentToolStep(
                            step=step_num,
                            tool_name=fn_name,
                            arguments=fn_args,
                            result_summary=_summarize_result(tool_result),
                        )
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_name": fn_name,
                            "content": json.dumps(tool_result),
                        }
                    )

                if submitted is not None:
                    return MemoryProposalItem(
                        proposal_id=f"PROP-2026-{idx:03d}",
                        source_finding_id=finding.finding_id,
                        matched_historical_case_id=submitted["matched_historical_case_id"],
                        match_decision=submitted["match_decision"],
                        similarity_confidence=submitted["similarity_confidence"],
                        version_compatible=submitted["version_compatible"],
                        applicability_conditions=submitted["applicability_conditions"],
                        reviewed_proof_method=submitted["reviewed_proof_method"],
                        historical_solution_reused=submitted["historical_solution_reused"],
                        repair_context=submitted["repair_context"],
                        redacted_evidence=redacted_ev,
                        reasoning_trace=submitted["reasoning_trace"],
                        execution_mode="AGENT_TOOL_LOOP",
                        agent_tool_trace=tool_trace,
                    )

            return self._deterministic_fallback_for_finding(
                idx=idx,
                finding=finding,
                rem=rem,
                approved_ids=approved_ids,
                redacted_ev=redacted_ev,
                fallback_reason=f"Agent reached MAX_AGENT_STEPS ({MAX_AGENT_STEPS}) without an accepted submission.",
                prior_trace=tool_trace,
            )
        except Exception as exc:
            return self._deterministic_fallback_for_finding(
                idx=idx,
                finding=finding,
                rem=rem,
                approved_ids=approved_ids,
                redacted_ev=redacted_ev,
                fallback_reason=str(exc),
                prior_trace=tool_trace,
            )

    @staticmethod
    def _normalize_approved_refs(approved_memory_refs: Optional[List[Any]]) -> Set[str]:
        approved_ids: Set[str] = set()
        for ref in approved_memory_refs or []:
            if isinstance(ref, str) and ref.strip():
                approved_ids.add(ref.strip())
            elif isinstance(ref, dict) and ref.get("case_id"):
                approved_ids.add(str(ref["case_id"]).strip())
        return approved_ids

    def analyze_and_propose(
        self,
        findings: List[FindingItem],
        remediations: List[RemediationRecord],
        approved_memory_refs: Optional[List[Any]] = None,
    ) -> MemoryAgentOutput:
        proposals: List[MemoryProposalItem] = []
        review_reqs: List[ReviewRequirementItem] = []
        remediation_map = {r.finding_id: r for r in remediations}
        approved_ids = self._normalize_approved_refs(approved_memory_refs)

        for idx, finding in enumerate(findings, start=1):
            rem = remediation_map.get(finding.finding_id)
            proposal = self._run_agent_loop_for_finding(idx, finding, rem, approved_ids)
            proposals.append(proposal)

            is_high_priority = (
                proposal.match_decision != "REUSE_VERIFIED_FIX"
                or proposal.version_compatible is False
            )
            priority = "HIGH" if is_high_priority else "STANDARD"

            if proposal.matched_historical_case_id:
                reason = (
                    f"Mandatory human-in-the-loop review before promoting {proposal.proposal_id} "
                    f"(decision={proposal.match_decision}, matched {proposal.matched_historical_case_id}, "
                    f"confidence {proposal.similarity_confidence * 100:.1f}%, "
                    f"version_compatible={proposal.version_compatible}). "
                    "Automatic promotion and model retraining are strictly disabled."
                )
            else:
                reason = (
                    f"Mandatory human-in-the-loop triage for {proposal.proposal_id} "
                    f"(source {proposal.source_finding_id}, decision={proposal.match_decision}; "
                    "no verified historical case matched). Automatic promotion and model retraining are strictly disabled."
                )

            review_reqs.append(
                ReviewRequirementItem(
                    item_id=proposal.proposal_id,
                    reason_for_review=reason,
                    review_priority=priority,
                    auto_promotion_blocked=True,
                    model_retraining_blocked=True,
                    required_reviewer_role="Bakry (Reporting & Memory Owner)",
                )
            )

        matched_scores = [
            p.similarity_confidence
            for p in proposals
            if p.matched_historical_case_id is not None
        ]
        matched_count = len(matched_scores)
        unmatched_count = len(proposals) - matched_count
        overall_accuracy = (
            round(sum(matched_scores) / matched_count, 4) if matched_count > 0 else 0.0
        )

        modes = {p.execution_mode for p in proposals}
        if not modes or modes == {"AGENT_TOOL_LOOP"}:
            overall_mode = "AGENT_TOOL_LOOP"
        elif modes == {"DETERMINISTIC_FALLBACK"}:
            overall_mode = "DETERMINISTIC_FALLBACK"
        else:
            overall_mode = "MIXED_AGENT_AND_FALLBACK"

        now_gmt3 = datetime.now(GMT_PLUS_3).strftime("%Y-%m-%d %H:%M:%S GMT+3")

        return MemoryAgentOutput(
            timestamp_gmt3=now_gmt3,
            overall_matching_accuracy=overall_accuracy,
            matched_count=matched_count,
            unmatched_count=unmatched_count,
            execution_mode=overall_mode,
            memory_proposals=proposals,
            review_requirements=review_reqs,
        )


if __name__ == "__main__":
    sample_findings = [
        FindingItem(
            finding_id="FND-101",
            title="SQL Injection in User Login Route",
            cve_id="CVE-2024-1234",
            cwe_id="CWE-89",
            technology="Node.js / Express / MySQL",
            version="4.18.2",
            affected_asset="/api/v1/auth/login",
            status="Confirmed",
            evidence="POST /api/v1/auth/login username=admin' AND SLEEP(5)-- token=secret_jwt_998123 from 192.168.1.55",
            impact="Critical: Full database compromise and authentication bypass.",
        )
    ]
    sample_remediations = [
        RemediationRecord(
            finding_id="FND-101",
            proposed_fix="Use mysql2 parameterized queries pool.execute()",
            decision="Approved",
            application_observation="Applied historical patch from MEM-2026-001 cleanly without downtime.",
            retest_result="Verified",
        )
    ]

    agent = SecurityMemoryAgent(db_path=str(_MEM_DIR / "memory_db.json"), model_name="llama3.1:8b")
    result = agent.analyze_and_propose(
        sample_findings,
        sample_remediations,
        approved_memory_refs=["MEM-2026-001"],
    )

    with open(_MEM_DIR / "memory_proposals_output.json", "w", encoding="utf-8") as out_f:
        out_f.write(result.model_dump_json(indent=2))

    print(f"[+] Security Memory Agent finished at {result.timestamp_gmt3} [{result.execution_mode}]")
    print(
        f"[+] Matched: {result.matched_count} | Unmatched: {result.unmatched_count} "
        f"| Avg Matched Confidence: {result.overall_matching_accuracy * 100:.1f}%"
    )
    print("[+] Saved output to: memory_proposals_output.json")
