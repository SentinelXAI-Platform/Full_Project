import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import ollama
from fpdf import FPDF
from fpdf.fonts import FontFace

# 1. Explicitly load Report Agent schemas from the current folder
_REPORT_DIR = Path(__file__).resolve().parent
_rep_spec = importlib.util.spec_from_file_location("report_schemas", _REPORT_DIR / "schemas.py")
_rep_schemas = importlib.util.module_from_spec(_rep_spec)
_rep_spec.loader.exec_module(_rep_schemas)

ReportAgentInput = _rep_schemas.ReportAgentInput
ReportSnapshotOutput = _rep_schemas.ReportSnapshotOutput
EvidenceLink = _rep_schemas.EvidenceLink
TimelineEntry = _rep_schemas.TimelineEntry

# 2. Explicitly load Security Memory Agent and its schemas from the sibling folder
MEMORY_AGENT_DIR = (
    _REPORT_DIR.parent / "07_Security_Memory_Mostafa_Bakry"
    if (_REPORT_DIR.parent / "07_Security_Memory_Mostafa_Bakry").exists()
    else _REPORT_DIR.parent / "Security Memory"
)
SecurityMemoryAgent = None
MemFindingItem = None
MemRemediationRecord = None

if MEMORY_AGENT_DIR.exists():
    _mem_spec = importlib.util.spec_from_file_location(
        "memory_agent_mod", MEMORY_AGENT_DIR / "memory_agent.py"
    )
    _mem_mod = importlib.util.module_from_spec(_mem_spec)
    _mem_spec.loader.exec_module(_mem_mod)

    SecurityMemoryAgent = _mem_mod.SecurityMemoryAgent
    MemFindingItem = _mem_mod.FindingItem
    MemRemediationRecord = _mem_mod.RemediationRecord

# Enforce GMT+3 Timezone across all report timestamps
GMT_PLUS_3 = timezone(timedelta(hours=3))


def convert_utc_to_gmt3(utc_str: str) -> str:
    """Converts ISO UTC timestamp to explicit GMT+3 string without fabricating invalid dates."""
    if not utc_str or not str(utc_str).strip():
        return f"INVALID_TIMESTAMP ({utc_str})"
    raw = str(utc_str).strip()
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(GMT_PLUS_3).strftime("%Y-%m-%d %H:%M:%S GMT+3")
    except Exception:
        return f"INVALID_TIMESTAMP ({raw})"


def redact_text(text: str, patterns: List[str]) -> str:
    """Enforces deterministic report redaction without corrupting natural-language prose."""
    if not text:
        return text
    if SecurityMemoryAgent is not None:
        return SecurityMemoryAgent.redact_sensitive_data(text, extra_patterns=patterns)

    redacted = re.sub(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/-]+=*", r"\1 [REDACTED]", text)
    for pat in patterns:
        if str(pat).strip().lower() == "eyj":
            redacted = re.sub(
                r"\beyJ[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)*\b",
                "[REDACTED_JWT]",
                redacted,
            )
            continue
        redacted = re.sub(
            rf"(?i)\b({re.escape(str(pat))}[A-Za-z0-9_-]*)\s*[:=]\s*['\"]?[^\s'\",;]+['\"]?",
            r"\1=[REDACTED]",
            redacted,
        )
    redacted = re.sub(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        "[REDACTED_JWT]",
        redacted,
    )
    redacted = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED_IP]", redacted)
    return redacted


def _pdf_safe(value: Any) -> str:
    """Sanitizes text so built-in Latin-1 PDF fonts never fail on Unicode punctuation."""
    text = "" if value is None else str(value)
    replacements = {
        "\u2192": "->",
        "\u2190": "<-",
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "-",
        "\u2026": "...",
        "\u00a0": " ",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", "replace").decode("latin-1")


class TraceablePDFReport(FPDF):
    def __init__(self, access_rule: str, generated_gmt3: str):
        super().__init__(format="A4")
        self.access_rule = _pdf_safe(access_rule)
        self.generated_gmt3 = _pdf_safe(generated_gmt3)

    def header(self):
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(180, 20, 20)
        self.cell(
            0,
            6,
            f"ACCESS CONTROL: {self.access_rule} | TIMEZONE: GMT+3",
            new_x="LMARGIN",
            new_y="NEXT",
            align="C",
        )
        self.set_text_color(80, 80, 80)
        self.set_font("Helvetica", "", 8)
        self.cell(
            0,
            5,
            f"06 / Reporting & Memory | Owner: SentinelX Group | Generated: {self.generated_gmt3}",
            new_x="LMARGIN",
            new_y="NEXT",
            align="C",
        )
        self.ln(3)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(
            0,
            10,
            f"Page {self.page_no()}/{{nb}} - Traceable Report Snapshot (Read-Only Replay Enforced)",
            align="C",
        )


class SecurityReportAgent:
    """Deterministic, traceable security report builder with dynamic LLM summary synthesis."""

    def __init__(self, model_name: str = "llama3.1:8b"):
        self.model_name = model_name

    def _draft_executive_narrative_with_llm(
        self,
        payload: ReportAgentInput,
        outcomes: Dict[str, List[Dict[str, Any]]],
        coverage_summary: Dict[str, Any],
        mem_proposals: List[Dict[str, Any]],
    ) -> str:
        """Synthesizes a strictly grounded Executive Summary from actual run telemetry."""
        run_scope = "partial run" if payload.run_summary_ref.is_partial_run else "full run"
        assessed_count = coverage_summary.get(
            "assessed_assets_count", len(payload.inventory_and_graph_refs)
        )
        cov_breakdown = coverage_summary.get("status_breakdown", {})

        finding_lines: List[str] = []
        for cat in ("Confirmed", "Candidate", "Rejected", "Inconclusive"):
            items = outcomes.get(cat, [])
            if items:
                labels = ", ".join(
                    f"{item['finding_id']} ({item['title']}, {item['cwe']}, status={item['repair_status']})"
                    for item in items
                )
                finding_lines.append(f"- {cat} ({len(items)}): {labels}")

        verified_reuses = [
            p
            for p in mem_proposals
            if p.get("matched_historical_case_id")
            and p.get("match_decision") == "REUSE_VERIFIED_FIX"
        ]
        partial_matches = [
            p
            for p in mem_proposals
            if p.get("matched_historical_case_id")
            and p.get("match_decision") == "PARTIAL_MATCH_REVIEW"
        ]
        unmatched_proposals = [
            p for p in mem_proposals if not p.get("matched_historical_case_id")
        ]

        remediation_lines = [
            f"- {r.remediation_id} (Finding {r.finding_id}): decision={r.decision}; retest={r.retest_result}"
            for r in payload.remediation_history_refs
        ]

        memory_lines: List[str] = []
        for p in verified_reuses:
            memory_lines.append(
                f"- Verified reuse for {p.get('source_finding_id')}: matched {p.get('matched_historical_case_id')} "
                f"(confidence {float(p.get('similarity_confidence', 0.0)) * 100:.0f}%)"
            )
        for p in partial_matches:
            memory_lines.append(
                f"- Partial review for {p.get('source_finding_id')}: candidate {p.get('matched_historical_case_id')} "
                f"(confidence {float(p.get('similarity_confidence', 0.0)) * 100:.0f}%)"
            )
        if unmatched_proposals:
            unmatched_ids = ", ".join(
                str(p.get("source_finding_id")) for p in unmatched_proposals
            )
            memory_lines.append(
                f"- No historical memory match for: {unmatched_ids} (requires manual remediation/triage)"
            )

        prompt = (
            "You are a Lead Cybersecurity Report Writer for Module 06 (Reporting & Memory, Owner: SentinelX Group).\n"
            "Write a professional, concise Executive Summary paragraph (5-7 sentences) strictly grounded in the run telemetry below.\n"
            "Rules:\n"
            "1. State the exact run ID, version tag, environment, whether it was a full or partial run, and run state.\n"
            "2. Summarize ONLY the recorded findings, remediations, and verified Security Memory reuses listed below without inventing any activity.\n"
            "3. Explicitly state documented coverage boundaries and make NO claim of universal vulnerability coverage.\n"
            "4. Plain text only, no markdown asterisks or headings.\n\n"
            f"RUN METADATA:\n"
            f"- Run ID: {payload.run_summary_ref.run_id} ({payload.run_summary_ref.version_tag})\n"
            f"- Environment: {payload.run_summary_ref.environment}\n"
            f"- Scope & State: {run_scope}, state='{payload.run_summary_ref.current_run_state}', assessed_assets={assessed_count}\n"
            f"- Objective: {payload.run_summary_ref.objective}\n\n"
            f"FINDINGS:\n"
            f"{chr(10).join(finding_lines) if finding_lines else '- None recorded'}\n\n"
            f"REMEDIATIONS:\n"
            f"{chr(10).join(remediation_lines) if remediation_lines else '- None recorded'}\n\n"
            f"SECURITY MEMORY ANALYSIS:\n"
            f"{chr(10).join(memory_lines) if memory_lines else '- No memory proposals generated'}\n\n"
            f"COVERAGE BREAKDOWN:\n"
            f"- Tested={cov_breakdown.get('Tested', 0)}, Blocked={cov_breakdown.get('Blocked', 0)}, "
            f"Unsupported={cov_breakdown.get('Unsupported', 0)}, Untested={cov_breakdown.get('Untested', 0)}, "
            f"Inconclusive={cov_breakdown.get('Inconclusive', 0)}"
        )

        try:
            res = ollama.chat(
                model=self.model_name,
                messages=[{"role": "user", "content": prompt}],
                options={"temperature": 0.1},
            )
            msg = res.get("message") if isinstance(res, dict) else getattr(res, "message", None)
            raw_content = (
                msg.get("content", "") if isinstance(msg, dict) else getattr(msg, "content", "")
            )
            text = str(raw_content).strip().replace("**", "").replace("#", "")
            if text:
                return text
        except Exception:
            pass

        # Dynamic deterministic fallback built purely from actual payload data
        confirmed_items = outcomes.get("Confirmed", [])
        candidate_items = outcomes.get("Candidate", [])
        rejected_items = outcomes.get("Rejected", [])
        inconclusive_items = outcomes.get("Inconclusive", [])

        parts: List[str] = [
            f"Run {payload.run_summary_ref.run_id} ({payload.run_summary_ref.version_tag}) executed as a "
            f"{run_scope} against {payload.run_summary_ref.environment} with state "
            f"'{payload.run_summary_ref.current_run_state}'."
        ]

        total_findings = (
            len(confirmed_items)
            + len(candidate_items)
            + len(rejected_items)
            + len(inconclusive_items)
        )
        if total_findings == 0:
            parts.append(
                f"Across {assessed_count} assessed assets, zero security findings were recorded."
            )
        else:
            cat_summaries: List[str] = []
            for label, items in (
                ("Confirmed", confirmed_items),
                ("Candidate", candidate_items),
                ("Rejected", rejected_items),
                ("Inconclusive", inconclusive_items),
            ):
                if items:
                    titles = "; ".join(f"{it['finding_id']}: {it['title']}" for it in items)
                    cat_summaries.append(f"{len(items)} {label} ({titles})")
            parts.append(
                f"Across {assessed_count} assessed assets, the assessment recorded {', '.join(cat_summaries)}."
            )

        if verified_reuses:
            reuse_desc = "; ".join(
                f"{p['matched_historical_case_id']} for {p['source_finding_id']}"
                for p in verified_reuses
            )
            parts.append(
                f"Security Memory matched verified historical remediation ({reuse_desc}), "
                f"with {len(payload.remediation_history_refs)} remediation record(s) tracked and all "
                "memory updates gated behind human review."
            )
        elif payload.remediation_history_refs:
            parts.append(
                f"{len(payload.remediation_history_refs)} remediation record(s) were tracked without "
                "reusing a pre-verified historical memory match, and all proposals remain gated behind human review."
            )
        else:
            parts.append(
                "No remediation records or verified historical memory reuses were applied during this run."
            )

        non_tested_parts = [
            f"{cov_breakdown.get(k, 0)} {k.lower()}"
            for k in ("Blocked", "Unsupported", "Untested", "Inconclusive")
            if cov_breakdown.get(k, 0) > 0
        ]
        if non_tested_parts:
            parts.append(
                f"Coverage included {cov_breakdown.get('Tested', 0)} tested area(s) alongside documented "
                f"limitations ({', '.join(non_tested_parts)}), and this report makes no claim of universal "
                "vulnerability coverage."
            )
        else:
            parts.append(
                f"Coverage included {cov_breakdown.get('Tested', 0)} tested area(s) within the defined "
                "scope, and this report makes no claim of universal vulnerability coverage."
            )

        return " ".join(parts)

    def build_report_snapshot(self, payload: ReportAgentInput) -> ReportSnapshotOutput:
        now_gmt3 = datetime.now(GMT_PLUS_3).strftime("%Y-%m-%d %H:%M:%S GMT+3")

        outcomes: Dict[str, List[Dict[str, Any]]] = {
            "Confirmed": [],
            "Candidate": [],
            "Rejected": [],
            "Inconclusive": [],
        }
        evidence_links: List[EvidenceLink] = []

        for f in payload.finding_refs:
            cat = f.outcome_category if f.outcome_category in outcomes else "Inconclusive"
            outcomes[cat].append(
                {
                    "finding_id": f.finding_id,
                    "title": f.title,
                    "cwe": f.cwe_id,
                    "asset": f.affected_asset,
                    "repair_status": f.current_repair_status,
                }
            )
            redacted_snip = redact_text(
                f.raw_evidence_snippet, payload.report_requirements.redaction_patterns
            )
            evidence_links.append(
                EvidenceLink(
                    finding_id=f.finding_id,
                    evidence_id=f.supporting_evidence_ref,
                    accessible_uri=f"evidence://runs/{payload.run_summary_ref.run_id}/{f.supporting_evidence_ref}",
                    material_conclusion_supported=f"{f.outcome_category}: {f.title} on {f.affected_asset}",
                    redacted_preview=redacted_snip,
                )
            )

        cov_counts = {
            "Tested": 0,
            "Untested": 0,
            "Unsupported": 0,
            "Blocked": 0,
            "Inconclusive": 0,
        }
        for c in payload.coverage_records:
            if c.status in cov_counts:
                cov_counts[c.status] += 1

        coverage_summary = {
            "assessed_assets_count": len(payload.inventory_and_graph_refs),
            "status_breakdown": cov_counts,
            "records": [c.model_dump() for c in payload.coverage_records],
            "universal_coverage_disclaimer": (
                "LIMITATION NOTICE: This assessment reflects only the specific stages, assets, and checks listed above. "
                "Blocked, unsupported, and untested areas remain unverified. No claim of universal vulnerability coverage is made."
            ),
        }

        remediation_summary = {
            "total_remediations_tracked": len(payload.remediation_history_refs),
            "records": [r.model_dump() for r in payload.remediation_history_refs],
        }

        timeline: List[TimelineEntry] = [
            TimelineEntry(
                event_id=e.event_id,
                timestamp_gmt3=convert_utc_to_gmt3(e.timestamp_utc),
                action=e.action_recorded,
                result=e.result_summary,
                decision=e.decision_taken,
                replay_mode="READ_ONLY_NO_DISPATCH",
            )
            for e in payload.event_refs
        ]

        mem_proposals: List[Dict[str, Any]] = []
        review_reqs: List[Dict[str, Any]] = []
        if SecurityMemoryAgent is not None and MEMORY_AGENT_DIR.exists():
            mem_agent = SecurityMemoryAgent(
                db_path=str(MEMORY_AGENT_DIR / "memory_db.json"),
                model_name=self.model_name,
            )
            mem_findings = [
                MemFindingItem(
                    finding_id=f.finding_id,
                    title=f.title,
                    cve_id=f.cve_id,
                    cwe_id=f.cwe_id,
                    technology=f.technology,
                    version=f.version,
                    affected_asset=f.affected_asset,
                    status=f.outcome_category,
                    evidence=f.raw_evidence_snippet,
                    impact=f.impact_assessment,
                )
                for f in payload.finding_refs
            ]
            mem_rems = [
                MemRemediationRecord(
                    finding_id=r.finding_id,
                    proposed_fix=r.proposal,
                    decision=r.decision,
                    application_observation=r.application_recovery_observation,
                    retest_result=r.retest_result,
                )
                for r in payload.remediation_history_refs
            ]
            approved_ids = [
                ref["case_id"]
                for ref in payload.approved_memory_refs
                if isinstance(ref, dict) and ref.get("case_id")
            ]
            mem_out = mem_agent.analyze_and_propose(
                mem_findings, mem_rems, approved_ids
            )
            mem_proposals = [p.model_dump() for p in mem_out.memory_proposals]
            review_reqs = [r.model_dump() for r in mem_out.review_requirements]

        narrative = self._draft_executive_narrative_with_llm(
            payload, outcomes, coverage_summary, mem_proposals
        )

        return ReportSnapshotOutput(
            snapshot_id=f"SNAP-{payload.run_summary_ref.run_id}",
            generated_at_gmt3=now_gmt3,
            bound_run_id=payload.run_summary_ref.run_id,
            bound_version=payload.run_summary_ref.version_tag,
            executive_narrative=narrative,
            findings_summary=outcomes,
            evidence_links=evidence_links,
            coverage_summary=coverage_summary,
            remediation_summary=remediation_summary,
            execution_timeline=timeline,
            memory_proposals=mem_proposals,
            review_requirements=review_reqs,
        )

    def export_to_pdf(
        self,
        snapshot: ReportSnapshotOutput,
        payload: ReportAgentInput,
        output_pdf_path: str,
    ):
        pdf = TraceablePDFReport(
            access_rule=payload.report_requirements.access_rules,
            generated_gmt3=snapshot.generated_at_gmt3,
        )
        pdf.alias_nb_pages()
        pdf.add_page()

        pdf.set_font("Helvetica", "B", 16)
        pdf.set_text_color(20, 40, 80)
        pdf.cell(
            0,
            10,
            _pdf_safe("Security Assessment & Traceable Report Snapshot"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(60, 60, 60)
        pdf.cell(
            0,
            6,
            _pdf_safe(
                f"Snapshot ID: {snapshot.snapshot_id} | Bound Run: {snapshot.bound_run_id} ({snapshot.bound_version})"
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.cell(
            0,
            6,
            _pdf_safe(
                f"Run State: {payload.run_summary_ref.current_run_state} | Partial Run: {payload.run_summary_ref.is_partial_run}"
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.ln(4)

        def ensure_space(needed_mm: float = 35.0):
            if pdf.get_y() + needed_mm > pdf.page_break_trigger:
                pdf.add_page()
            pdf.set_x(pdf.l_margin)

        def write_block(line_h: float, text: Any):
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(0, line_h, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")

        def section_header(title: str, min_content_mm: float = 32.0):
            ensure_space(min_content_mm)
            pdf.set_font("Helvetica", "B", 12)
            pdf.set_fill_color(230, 236, 245)
            pdf.set_text_color(20, 40, 80)
            pdf.cell(0, 8, _pdf_safe(f"  {title}"), fill=True, new_x="LMARGIN", new_y="NEXT")
            pdf.ln(2)
            pdf.set_text_color(20, 20, 20)
            pdf.set_font("Helvetica", "", 9)

        section_header("1. Executive Run Summary (LLM Synthesized - GMT+3)")
        write_block(5, snapshot.executive_narrative)
        pdf.ln(4)

        section_header("2. Findings Summary & Current Repair Status")
        header_style = FontFace(emphasis="BOLD", color=255, fill_color=(30, 60, 114))
        if payload.finding_refs:
            with pdf.table(
                col_widths=(22, 25, 55, 43, 45),
                headings_style=header_style,
                line_height=6,
            ) as table:
                table.row(["ID", "Category", "Title & CWE", "Affected Asset", "Repair Status"])
                for f in payload.finding_refs:
                    table.row(
                        [
                            _pdf_safe(f.finding_id),
                            _pdf_safe(f.outcome_category),
                            _pdf_safe(f"{f.title} ({f.cwe_id})"),
                            _pdf_safe(f.affected_asset),
                            _pdf_safe(f.current_repair_status),
                        ]
                    )
        else:
            write_block(5, "No findings recorded for this run.")
        pdf.ln(4)

        section_header("3. Traceable Evidence Links (Redacted)")
        if snapshot.evidence_links:
            for ev in snapshot.evidence_links:
                ensure_space(24.0)
                pdf.set_font("Helvetica", "B", 9)
                pdf.cell(
                    0,
                    5,
                    _pdf_safe(
                        f"[{ev.evidence_id}] -> {ev.accessible_uri} (Finding: {ev.finding_id})"
                    ),
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
                pdf.set_font("Helvetica", "", 8)
                write_block(
                    4,
                    f"Conclusion: {ev.material_conclusion_supported}\n"
                    f"Redacted Evidence: {ev.redacted_preview}",
                )
                pdf.ln(2)
        else:
            write_block(5, "No evidence links recorded.")
            pdf.ln(2)

        section_header("4. Coverage Summary & Explicit Limitations", min_content_mm=45.0)
        pdf.set_font("Helvetica", "B", 8)
        write_block(4, snapshot.coverage_summary["universal_coverage_disclaimer"])
        pdf.ln(2)
        pdf.set_font("Helvetica", "", 8)
        if payload.coverage_records:
            with pdf.table(
                col_widths=(45, 45, 25, 75),
                headings_style=header_style,
                line_height=6,
            ) as table:
                table.row(["Target Area", "Check Type", "Status", "Documented Reason"])
                for c in payload.coverage_records:
                    table.row(
                        [
                            _pdf_safe(c.target_area),
                            _pdf_safe(c.check_type),
                            _pdf_safe(c.status),
                            _pdf_safe(c.reason),
                        ]
                    )
        else:
            write_block(5, "No coverage records supplied.")
        pdf.ln(4)

        section_header("5. Remediation Summary & Verification", min_content_mm=45.0)
        if payload.remediation_history_refs:
            for r in payload.remediation_history_refs:
                ensure_space(36.0)
                write_block(
                    5,
                    f"[{r.remediation_id} | Finding {r.finding_id}] Decision: {r.decision}\n"
                    f"Proposal: {r.proposal}\n"
                    f"Observation: {r.application_recovery_observation}\n"
                    f"Retest Result: {r.retest_result}",
                )
                pdf.ln(2)
        else:
            write_block(5, "No remediation actions recorded.")
            pdf.ln(2)

        section_header("6. Execution Timeline (GMT+3 | Replay: Read-Only)", min_content_mm=45.0)
        if snapshot.execution_timeline:
            with pdf.table(
                col_widths=(20, 38, 47, 45, 40),
                headings_style=header_style,
                line_height=5,
            ) as table:
                table.row(["Event", "Timestamp (GMT+3)", "Action Recorded", "Result", "Decision"])
                for t in snapshot.execution_timeline:
                    table.row(
                        [
                            _pdf_safe(t.event_id),
                            _pdf_safe(t.timestamp_gmt3),
                            _pdf_safe(t.action),
                            _pdf_safe(t.result),
                            _pdf_safe(t.decision),
                        ]
                    )
        else:
            write_block(5, "No execution timeline events recorded.")
        pdf.ln(4)

        section_header(
            "7. Security Memory Proposals & Mandatory Review Requirements",
            min_content_mm=45.0,
        )
        if snapshot.memory_proposals:
            for mp in snapshot.memory_proposals:
                ensure_space(42.0)
                matched_id = mp.get("matched_historical_case_id")
                matched_label = matched_id if matched_id else "None - No Verified Prior Match"
                conf_pct = f"{float(mp.get('similarity_confidence', 0.0)) * 100:.1f}%"
                ver_compat = mp.get("version_compatible")
                ver_label = "N/A" if ver_compat is None else str(ver_compat)
                trace_steps = mp.get("agent_tool_trace") or []
                trace_str = (
                    " -> ".join(str(s.get("tool_name", "")) for s in trace_steps)
                    if trace_steps
                    else "None"
                )
                pdf.set_font("Helvetica", "B", 8)
                write_block(
                    4,
                    f"Proposal ID: {mp['proposal_id']} | Finding: {mp.get('source_finding_id', 'N/A')} | "
                    f"Decision: {mp.get('match_decision', 'N/A')}",
                )
                pdf.set_font("Helvetica", "", 8)
                write_block(
                    4,
                    f"Matched Prior Case: {matched_label} | Confidence: {conf_pct} | "
                    f"Mode: {mp.get('execution_mode', 'N/A')} | Version Compatible: {ver_label}\n"
                    f"Applicability: {mp.get('applicability_conditions', '')}\n"
                    f"Historical Solution: {mp.get('historical_solution_reused', '')}\n"
                    f"Redacted Evidence: {mp.get('redacted_evidence', '')}\n"
                    f"Agent Tool Trace: {trace_str}",
                )
                pdf.ln(2)
        else:
            write_block(5, "No Security Memory proposals generated.")
            pdf.ln(2)

        if snapshot.review_requirements:
            for rr in snapshot.review_requirements:
                ensure_space(16.0)
                pdf.set_font("Helvetica", "B", 8)
                priority = rr.get("review_priority", "STANDARD")
                write_block(
                    4,
                    f"[REVIEW GATE ({priority}) - {rr['item_id']}] {rr['reason_for_review']}",
                )
                pdf.ln(1)
        else:
            write_block(5, "No review requirements generated.")

        pdf.output(output_pdf_path)


if __name__ == "__main__":
    input_path = _REPORT_DIR / "sample_run_input.json"
    with open(input_path, "r", encoding="utf-8") as f:
        raw_data = json.load(f)

    validated_input = ReportAgentInput(**raw_data)
    agent = SecurityReportAgent(model_name="llama3.1:8b")

    snapshot = agent.build_report_snapshot(validated_input)

    json_out = _REPORT_DIR / "report_snapshot_output.json"
    with open(json_out, "w", encoding="utf-8") as f:
        f.write(snapshot.model_dump_json(indent=2))

    pdf_filename = _REPORT_DIR / f"Security_Report_{snapshot.bound_run_id}.pdf"
    agent.export_to_pdf(snapshot, validated_input, str(pdf_filename))

    print(f"[+] Report Snapshot generated at: {snapshot.generated_at_gmt3}")
    print(f"[+] Saved JSON Snapshot: {json_out.name}")
    print(f"[+] Saved PDF Report:    {pdf_filename.name}")
