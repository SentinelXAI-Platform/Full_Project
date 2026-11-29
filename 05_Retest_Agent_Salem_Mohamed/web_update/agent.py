"""
agent.py
--------
The "05 / Retest" agent with full Web and Network target support.

Follows the SentinelX multi-agent pipeline:
  1. Input validation: strict validation against RetestInput.
  2. Model reasoning: generates structured draft plan & results via Gemini.
  3. Output schema validation: enforces VerificationResult and CommonOutput types.
  4. Deterministic contract enforcement: code-level overrides for hard security rules.
  5. Runtime binding: attaches trusted runtime IDs and metadata.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional, Tuple
from pydantic import ValidationError

from gemini_client import GeminiClient, GeminiCallError
from prompts import SYSTEM_PROMPT, build_user_prompt
from schemas import (
    CommonOutput,
    GateType,
    RetestAgentResult,
    RetestInput,
    RuntimeBinding,
    TaskStatus,
    Verdict,
    VerificationResult,
)
import capability_registry

AGENT_ID = "retest-agent"
SCHEMA_VERSION = "2.0-web"


class RetestAgentError(RuntimeError):
    """Raised when task input is invalid or processing cannot proceed."""


class RetestAgent:
    def __init__(self, gemini_client: Optional[GeminiClient] = None) -> None:
        self._gemini = gemini_client or GeminiClient()

    # ------------------------------------------------------------------ #
    # Public Entry Points
    # ------------------------------------------------------------------ #

    def handle_task(self, raw_task_input: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main entry point. Validates task input, queries Gemini for draft
        verification results, enforces deterministic contract rules, and attaches
        runtime bindings.
        """
        task_input = self._validate_input(raw_task_input)

        try:
            draft = self._gemini.generate_json(
                system_prompt=SYSTEM_PROMPT,
                user_prompt=build_user_prompt(task_input),
            )
        except GeminiCallError as exc:
            return self._failure_envelope(task_input, reason=str(exc))

        common_output, verification_result = self._validate_output(draft)
        common_output, verification_result = self._enforce_contract_rules(
            task_input, common_output, verification_result
        )

        result = RetestAgentResult(
            runtime=self._runtime_binding(task_input),
            common_output=common_output,
            verification_result=verification_result,
        )
        return result.model_dump(mode="json")

    def execute_capabilities(self, task_input_dict: Dict[str, Any], actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Deterministic capability dispatcher.
        Runs registered web/network checks using parameters and access context.
        """
        task_input = self._validate_input(task_input_dict)
        access_ctx = task_input.role_input.access_and_health_context.model_dump()

        results = []
        for action in actions:
            cap_id = action.get("capability_id", "")
            params = action.get("parameters", {})
            cap_result = capability_registry.execute(cap_id, params, access_ctx)
            results.append({
                "action_id": action.get("action_id", str(uuid.uuid4())),
                "capability_id": cap_id,
                "outcome": cap_result.outcome,
                "detail": cap_result.detail,
                "raw": cap_result.raw,
                "observed_at": cap_result.observed_at,
            })
        return results

    # ------------------------------------------------------------------ #
    # Validation
    # ------------------------------------------------------------------ #

    @staticmethod
    def _validate_input(raw: Dict[str, Any]) -> RetestInput:
        try:
            return RetestInput.model_validate(raw)
        except ValidationError as exc:
            raise RetestAgentError(
                f"Invalid task input for Retest agent - refusing to guess fields:\n{exc}"
            ) from exc

    @staticmethod
    def _validate_output(draft: Dict[str, Any]) -> Tuple[CommonOutput, VerificationResult]:
        try:
            common_output = CommonOutput.model_validate(draft["common_output"])
            verification_result = VerificationResult.model_validate(
                draft["verification_result"]
            )
        except (KeyError, ValidationError) as exc:
            raise RetestAgentError(
                f"Model draft did not match required VerificationResult contract shape:\n{exc}"
            ) from exc
        return common_output, verification_result

    # ------------------------------------------------------------------ #
    # Contract & Handoff Rule Enforcement
    # ------------------------------------------------------------------ #

    @staticmethod
    def _enforce_contract_rules(
        task_input: RetestInput,
        common_output: CommonOutput,
        vr: VerificationResult,
    ) -> Tuple[CommonOutput, VerificationResult]:
        notes: List[str] = []

        # Rule 1: A missing required check prevents PASS.
        if vr.verdict == Verdict.PASS_ and not vr.security_check_results:
            vr.verdict = Verdict.INCONCLUSIVE
            vr.verdict_reason = (
                "Overridden from PASS: no security_check_results were produced. "
                f"Original reason: {vr.verdict_reason}"
            )
            notes.append("verdict downgraded to INCONCLUSIVE: missing required security checks")

        # Rule 2: Related variations specified in input must have variation_check_results.
        if vr.verdict == Verdict.PASS_ and task_input.role_input.related_variations and not vr.variation_check_results:
            vr.verdict = Verdict.INCONCLUSIVE
            vr.verdict_reason = (
                "Overridden from PASS: related_variations were specified but no "
                f"variation_check_results were produced. Original reason: {vr.verdict_reason}"
            )
            notes.append("verdict downgraded to INCONCLUSIVE: required variation checks missing")

        # Rule 3: Legitimate path functional health must be demonstrated.
        # A blocked negative check alone does not prove a fix.
        if vr.verdict == Verdict.PASS_ and not vr.functional_check_results:
            vr.verdict = Verdict.INCONCLUSIVE
            vr.verdict_reason = (
                "Overridden from PASS: no functional_check_results confirming legitimate "
                f"access / workflows still work. Original reason: {vr.verdict_reason}"
            )
            notes.append("verdict downgraded to INCONCLUSIVE: legitimate application health unconfirmed")

        # Rule 4: If functional check failed (e.g. normal user request got 500 error or was blocked),
        # the patch broke legitimate business functionality -> verdict must be FAIL.
        any_functional_fail = any(
            c.outcome in ("FAIL", "ERROR") for c in vr.functional_check_results
        )
        if any_functional_fail and vr.verdict == Verdict.PASS_:
            vr.verdict = Verdict.FAIL
            vr.verdict_reason = (
                "Overridden from PASS to FAIL: functional check failed, indicating the fix broke "
                f"legitimate application functionality. Original reason: {vr.verdict_reason}"
            )
            notes.append("verdict downgraded to FAIL: patch broke legitimate functional workflow")

        # Rule 5: Twin verification cannot close a Real finding.
        env = task_input.common.environment_kind.value
        if env in ("TWIN", "BOTH") and "real" not in vr.closure_recommendation.lower() \
                and vr.verdict == Verdict.PASS_:
            vr.closure_recommendation = (
                "Closure NOT recommended from this result: verification executed in a "
                f"{env} environment and cannot close a Real finding by itself. "
                f"Original recommendation: {vr.closure_recommendation}"
            )
            common_output.required_gate = GateType.REVIEW
            if common_output.status == TaskStatus.DONE:
                common_output.status = TaskStatus.NEEDS_REVIEW
            notes.append("closure blocked: TWIN/BOTH verification cannot close a REAL finding alone")

        # Rule 6: Failed retest returns evidence for replanning, not automatic reapplication.
        if vr.verdict == Verdict.FAIL:
            if not common_output.next_objective:
                common_output.next_objective = (
                    "Return verification evidence to Patch / Orchestrator for replanning; "
                    "vulnerability still reproduces or functional regression detected."
                )
            if common_output.status == TaskStatus.DONE:
                common_output.status = TaskStatus.NEEDS_REVIEW
            notes.append("verdict is FAIL: routed for replanning, auto-reapplication disallowed")

        if notes:
            common_output.assumptions = list(common_output.assumptions) + notes

        return common_output, vr

    # ------------------------------------------------------------------ #
    # Runtime Envelope & Failure Fallback
    # ------------------------------------------------------------------ #

    @staticmethod
    def _runtime_binding(task_input: RetestInput) -> RuntimeBinding:
        return RuntimeBinding(
            schema_version=SCHEMA_VERSION,
            workspace_id=task_input.common.workspace_id,
            run_id=task_input.common.run_id,
            environment_id=task_input.common.environment_id,
            agent_id=AGENT_ID,
            model_call_id=str(uuid.uuid4()),
        )

    def _failure_envelope(self, task_input: RetestInput, reason: str) -> Dict[str, Any]:
        result = RetestAgentResult(
            runtime=self._runtime_binding(task_input),
            common_output=CommonOutput(
                status=TaskStatus.FAILED,
                artifact_refs=[],
                evidence_refs=[],
                proposed_actions=[],
                assumptions=[],
                coverage_gaps=["Model reasoning call failed; verification could not be concluded."],
                required_gate=None,
                concise_rationale=f"Retest agent encountered runtime failure: {reason}",
                next_objective="Retry Retest task once tool/network issue is resolved.",
            ),
            verification_result=VerificationResult(
                verification_plan=[],
                security_check_results=[],
                variation_check_results=[],
                functional_check_results=[],
                control_and_health_results=[],
                tested_state_ref=task_input.role_input.current_target_state_ref,
                verdict=Verdict.INCONCLUSIVE,
                verdict_reason=f"Runtime error: {reason}",
                closure_recommendation="Do not close; retry verification.",
            ),
        )
        return result.model_dump(mode="json")
