"""
schemas.py
----------
Strict data contracts for the SentinelX "05 / Retest" agent with extended
first-class support for Web targets alongside Network targets.

Encoded strictly according to:
SentinelX AI / Network & Web Shared Agent Contracts v1.0.

Two primary layers:
  1. Common input/output  -> shared by every role in the pipeline.
  2. Role-specific input/output -> Retest's own fields (RetestRoleInput / VerificationResult).
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


# --------------------------------------------------------------------------- #
# Shared Enums
# --------------------------------------------------------------------------- #

class EnvironmentKind(str, Enum):
    REAL = "REAL"
    TWIN = "TWIN"
    BOTH = "BOTH"


class TaskStatus(str, Enum):
    DONE = "DONE"
    MORE_WORK = "MORE_WORK"
    BLOCKED = "BLOCKED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    FAILED = "FAILED"


class GateType(str, Enum):
    INPUT = "INPUT"
    AUTHORIZATION = "AUTHORIZATION"
    APPROVAL = "APPROVAL"
    REVIEW = "REVIEW"


class VerificationPurpose(str, Enum):
    PRE_APPLICATION = "PRE_APPLICATION"
    POST_CHANGE_RETEST = "POST_CHANGE_RETEST"


class Verdict(str, Enum):
    PASS_ = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class TargetCategory(str, Enum):
    NETWORK = "NETWORK"
    WEB = "WEB"
    HYBRID = "HYBRID"


# --------------------------------------------------------------------------- #
# Common Input (identical across all SentinelX roles)
# --------------------------------------------------------------------------- #

class CommonInput(BaseModel):
    workspace_id: str
    run_id: str
    task_id: str
    environment_id: str
    environment_kind: EnvironmentKind
    objective: str
    selected_stages: List[str] = Field(default_factory=list)
    scope_ref: str
    context_refs: List[str] = Field(default_factory=list)
    evidence_refs: List[str] = Field(default_factory=list)
    available_capabilities: List[Dict[str, Any]] = Field(default_factory=list)
    remaining_budget: Dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------------------------- #
# 05 / Retest - Role-Specific Input (with Web Extensions)
# --------------------------------------------------------------------------- #

class RelatedVariation(BaseModel):
    description: str
    source_or_identity: Optional[str] = None
    condition: Optional[str] = None
    target_endpoint: Optional[str] = None
    payload_or_encoding: Optional[str] = None
    http_method: Optional[str] = None


class AccessAndHealthContext(BaseModel):
    valid_identities: List[str] = Field(default_factory=list)
    assessment_sources: List[str] = Field(default_factory=list)
    tool_controls: List[str] = Field(default_factory=list)
    target_service_health: Optional[str] = None
    # Web-specific context attributes
    base_url: Optional[str] = None
    auth_headers: Optional[Dict[str, str]] = Field(default_factory=dict)
    session_cookies: Optional[Dict[str, str]] = Field(default_factory=dict)
    tls_verify: Optional[bool] = True
    rate_limit_per_minute: Optional[int] = None


class RetestRoleInput(BaseModel):
    original_finding_ref: str = Field(
        ...,
        description="Original accepted finding, proof method, HTTP request/response or network evidence."
    )
    change_ref: str = Field(
        ...,
        description="Exact proposed patch or observed applied change (code fix, WAF rule, input sanitizer, config change)."
    )
    current_target_state_ref: str = Field(
        ...,
        description="Current state of the environment or application build to be tested."
    )
    independent_expectations: str = Field(
        ...,
        description="Reviewed expected security and functional behavior across both negative probes and legitimate traffic."
    )
    related_variations: List[RelatedVariation] = Field(default_factory=list)
    access_and_health_context: AccessAndHealthContext
    verification_purpose: VerificationPurpose
    target_category: Optional[TargetCategory] = Field(
        default=TargetCategory.WEB,
        description="Indicates whether the primary target under test is WEB, NETWORK, or HYBRID."
    )


class RetestInput(BaseModel):
    """Full input envelope received for one Retest task."""
    common: CommonInput
    role_input: RetestRoleInput


# --------------------------------------------------------------------------- #
# Common Output (Standard SentinelX shape)
# --------------------------------------------------------------------------- #

class ProposedAction(BaseModel):
    capability_id: str
    capability_version: str
    stage: str
    asset_ids: List[str] = Field(default_factory=list)
    environment: EnvironmentKind
    parameter_ref: Optional[str] = None
    evidence_refs: List[str] = Field(default_factory=list)
    dependency_ids: List[str] = Field(default_factory=list)
    cleanup_plan_ref: Optional[str] = None


class CommonOutput(BaseModel):
    status: TaskStatus
    artifact_refs: List[str] = Field(default_factory=list)
    evidence_refs: List[str] = Field(default_factory=list)
    proposed_actions: List[ProposedAction] = Field(default_factory=list)
    assumptions: List[str] = Field(default_factory=list)
    coverage_gaps: List[str] = Field(default_factory=list)
    required_gate: Optional[GateType] = None
    concise_rationale: Optional[str] = None
    next_objective: Optional[str] = None


# --------------------------------------------------------------------------- #
# 05 / Retest - Role-Specific Output: VerificationResult
# --------------------------------------------------------------------------- #

class CheckResult(BaseModel):
    check_id: str
    description: str
    outcome: str  # "REPRODUCIBLE" / "NOT_REPRODUCIBLE" / "PASS" / "FAIL" / "ERROR" / "INCONCLUSIVE"
    evidence_refs: List[str] = Field(default_factory=list)
    notes: Optional[str] = None
    request_summary: Optional[str] = None
    response_status: Optional[int] = None


class VerificationPlanItem(BaseModel):
    check_id: str
    registered_capability_id: str
    prerequisites: List[str] = Field(default_factory=list)
    independently_grounded_expectation: str
    target_endpoint_or_host: Optional[str] = None


class ControlAndHealthResult(BaseModel):
    item: str
    status: str
    evidence_ref: Optional[str] = None
    notes: Optional[str] = None


class VerificationResult(BaseModel):
    verification_plan: List[VerificationPlanItem] = Field(default_factory=list)
    security_check_results: List[CheckResult] = Field(
        default_factory=list,
        description="Negative checks: verify the reported vulnerability / unauthorized input is blocked/sanitized."
    )
    variation_check_results: List[CheckResult] = Field(
        default_factory=list,
        description="Variation checks: bypass encodings, alternative methods, boundary values."
    )
    functional_check_results: List[CheckResult] = Field(
        default_factory=list,
        description="Positive checks: verify legitimate users and business workflows remain fully functional."
    )
    control_and_health_results: List[ControlAndHealthResult] = Field(
        default_factory=list,
        description="Environment health, web endpoint availability, SSL/TLS and auth context verification."
    )
    tested_state_ref: str
    verdict: Verdict
    verdict_reason: str
    closure_recommendation: str

    @field_validator("verdict_reason")
    @classmethod
    def reason_required(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("verdict_reason must not be empty (contract: 'PASS / FAIL / INCONCLUSIVE with reason').")
        return v


# --------------------------------------------------------------------------- #
# Runtime Binding & Envelope
# --------------------------------------------------------------------------- #

class RuntimeBinding(BaseModel):
    schema_version: str
    workspace_id: str
    run_id: str
    environment_id: str
    agent_id: str
    model_call_id: str


class RetestAgentResult(BaseModel):
    runtime: RuntimeBinding
    common_output: CommonOutput
    verification_result: VerificationResult
