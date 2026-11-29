from pydantic import BaseModel, Field, field_validator
from typing import List, Optional, Dict, Any, TypedDict, Union
from enum import Enum
from datetime import datetime

class SecurityState(TypedDict):
    """Main state object for the workflow containing all agent data."""
    task: str
    target: str
    domain: str
    environment: str
    auto_fix: bool
    findings: List[Dict[str, Any]]
    current_agent: str
    agent_results: Dict[str, Any]
    discovery_data: Optional[Dict[str, Any]]
    pentesting_data: Optional[Dict[str, Any]]
    patch_data: Optional[Dict[str, Any]]
    retest_data: Optional[Dict[str, Any]]
    reporting_data: Optional[Dict[str, Any]]
    executive_report: Optional[str]
    execution_log: List[str]
    assessment_id: str

class SecurityDomain(str, Enum):
    NETWORK = "network"
    SYSTEMS = "systems"
    WEB_APP = "web_app"

class AgentTeam(str, Enum):
    BRAIN = "brain"
    BLUE_TEAM = "blue_team"
    RED_TEAM = "red_team"
    GOVERNANCE = "governance"

class AgentStatus(str, Enum):
    IDLE = "idle"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"

class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class RemediationStatus(str, Enum):
    RESOLVED_AUTONOMOUSLY = "resolved_autonomously"
    REQUIRES_HUMAN = "requires_human"
    AUDIT_ONLY = "audit_only"
    IN_PROGRESS = "in_progress"
    REQUIRES_INVESTIGATION = "requires_investigation"
    REQUIRES_IMMEDIATE_ACTION = "requires_immediate_action"

class AgentInfo(BaseModel):
    agent_id: str
    name: str
    role: str
    team: AgentTeam
    description: str
    status: AgentStatus = AgentStatus.IDLE
    last_action: Optional[str] = "Ready for execution"
    progress: int = 0

class AssessmentRequest(BaseModel):
    model_config = {"extra": "allow"}

    target: str = Field(..., example="testphp.vulnweb.com or 127.0.0.1:8080")
    domain: SecurityDomain = SecurityDomain.WEB_APP
    environment: str = Field(default="real", description="Target environment: real, twin, or both")
    auto_fix: bool = Field(default=True, description="If True, AI Auto-Fixes vulnerabilities. If False, Audit Only.")
    note: Optional[str] = "Standard Security Assessment"
    discovery_profile: Optional[str] = "web"
    scope_options: Optional[Dict[str, Any]] = None
    auth_config: Optional[Dict[str, Any]] = None
    runtime_headers: Optional[Dict[str, str]] = None
    auth_sessions: Optional[List[Dict[str, Any]]] = None

    @field_validator("domain", mode="before")
    @classmethod
    def normalize_domain(cls, v: Any) -> SecurityDomain:
        if isinstance(v, SecurityDomain):
            return v
        if not v:
            return SecurityDomain.WEB_APP
        s = str(v).lower()
        if "web" in s or "safe" in s or "full" in s or "app" in s:
            return SecurityDomain.WEB_APP
        elif "net" in s:
            return SecurityDomain.NETWORK
        elif "sys" in s:
            return SecurityDomain.SYSTEMS
        return SecurityDomain.WEB_APP

class AssessmentResponse(BaseModel):
    assessment_id: str
    target: str
    domain: SecurityDomain
    status: str
    started_at: datetime
    message: str

class Finding(BaseModel):
    id: str
    domain: SecurityDomain
    title: str
    description: str
    severity: RiskLevel
    affected_asset: str
    cve_id: Optional[str] = None
    discovered_by: str
    recommendation: str
    remediation_status: RemediationStatus
    remediation_details: str
    timestamp: datetime
