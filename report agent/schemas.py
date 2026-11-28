from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

# --- ROLE-SPECIFIC INPUTS ---
class RunSummaryRef(BaseModel):
    run_id: str
    version_tag: str
    objective: str
    selected_stages: List[str]
    completed_stages: List[str]
    environment: str
    current_run_state: str  # e.g., "Completed", "Partial - Halted on Stage 4"
    is_partial_run: bool

class AssetGraphRef(BaseModel):
    asset_id: str
    asset_type: str
    service_name: str
    relationships: List[str]
    source_evidence: str

class FindingRef(BaseModel):
    finding_id: str
    title: str
    cve_id: Optional[str] = "N/A"
    cwe_id: Optional[str] = "N/A"
    technology: str
    version: str
    affected_asset: str
    outcome_category: str  # Confirmed, Candidate, Rejected, Inconclusive
    supporting_evidence_ref: str
    raw_evidence_snippet: str
    impact_assessment: str
    current_repair_status: str

class CoverageRecord(BaseModel):
    target_area: str
    check_type: str
    status: str  # Tested, Untested, Unsupported, Blocked, Inconclusive
    reason: str

class RemediationHistoryRef(BaseModel):
    remediation_id: str
    finding_id: str
    proposal: str
    decision: str
    application_recovery_observation: str
    retest_result: str

class EventRef(BaseModel):
    event_id: str
    timestamp_utc: str
    stage: str
    action_recorded: str
    result_summary: str
    decision_taken: str

class ReportRequirements(BaseModel):
    audience: str
    language: str
    export_format: str = "PDF"
    access_rules: str = "CONFIDENTIAL - INTERNAL SECURITY TEAM ONLY"
    redaction_patterns: List[str] = ["password", "token", "secret", "apikey"]

class ReportAgentInput(BaseModel):
    run_summary_ref: RunSummaryRef
    inventory_and_graph_refs: List[AssetGraphRef]
    finding_refs: List[FindingRef] = []
    coverage_records: List[CoverageRecord]
    remediation_history_refs: List[RemediationHistoryRef] = []
    event_refs: List[EventRef]
    report_requirements: ReportRequirements
    approved_memory_refs: List[Dict[str, Any]] = []

# --- ROLE-SPECIFIC OUTPUTS ---
class EvidenceLink(BaseModel):
    finding_id: str
    evidence_id: str
    accessible_uri: str
    material_conclusion_supported: str
    redacted_preview: str

class TimelineEntry(BaseModel):
    event_id: str
    timestamp_gmt3: str
    action: str
    result: str
    decision: str
    replay_mode: str = "READ_ONLY_NO_DISPATCH"

class ReportSnapshotOutput(BaseModel):
    snapshot_id: str
    generated_at_gmt3: str
    owner: str = "SentinelX Group | Owner: Bakry (06 Reporting & Memory)"
    bound_run_id: str
    bound_version: str
    executive_narrative: str
    findings_summary: Dict[str, Any]
    evidence_links: List[EvidenceLink]
    coverage_summary: Dict[str, Any]
    remediation_summary: Dict[str, Any]
    execution_timeline: List[TimelineEntry]
    memory_proposals: List[Dict[str, Any]]
    review_requirements: List[Dict[str, Any]]