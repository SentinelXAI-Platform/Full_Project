from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class FindingItem(BaseModel):
    finding_id: str
    title: str
    cve_id: Optional[str] = "N/A"
    cwe_id: Optional[str] = "N/A"
    technology: str
    version: str
    affected_asset: str
    status: str  # Confirmed, Candidate, Rejected, Inconclusive
    evidence: str
    impact: str

class RemediationRecord(BaseModel):
    finding_id: str
    proposed_fix: str
    decision: str  # Approved, Rejected, Pending
    application_observation: str
    retest_result: str  # Verified, Unresolved, Failed

class AgentToolStep(BaseModel):
    """Audit record of a single bounded tool call executed by the Security Memory Agent."""
    step: int
    tool_name: str
    arguments: Dict[str, Any]
    result_summary: str


class MemoryProposalItem(BaseModel):
    proposal_id: str
    source_finding_id: str
    matched_historical_case_id: Optional[str] = None
    match_decision: str = Field(
        default="NO_MATCH",
        description="REUSE_VERIFIED_FIX, PARTIAL_MATCH_REVIEW, NO_MATCH_NEW_CANDIDATE, or NO_MATCH",
    )
    similarity_confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Confidence score between 0.0 and 1.0",
    )
    version_compatible: Optional[bool] = None
    applicability_conditions: str
    reviewed_proof_method: str
    historical_solution_reused: str
    repair_context: str
    redacted_evidence: str
    reasoning_trace: str
    execution_mode: str = "AGENT_TOOL_LOOP"
    agent_tool_trace: List[AgentToolStep] = Field(default_factory=list)


class ReviewRequirementItem(BaseModel):
    item_id: str
    reason_for_review: str
    review_priority: str = "STANDARD"  # STANDARD or HIGH
    auto_promotion_blocked: bool = True
    model_retraining_blocked: bool = True
    required_reviewer_role: str = "Security Lead (Bakry)"


class MemoryAgentOutput(BaseModel):
    timestamp_gmt3: str
    overall_matching_accuracy: float
    matched_count: int = 0
    unmatched_count: int = 0
    execution_mode: str = "AGENT_TOOL_LOOP"
    memory_proposals: List[MemoryProposalItem]
    review_requirements: List[ReviewRequirementItem]