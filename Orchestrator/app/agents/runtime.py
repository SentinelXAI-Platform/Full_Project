from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.agents.registry import AGENTS_REGISTRY, STORED_FINDINGS
from app.api.websocket import manager
from app.schemas.assessment import (
    AgentStatus,
    Finding,
    RemediationStatus,
    RiskLevel,
    SecurityDomain,
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def set_agent(agent_id: str, status: AgentStatus, action: str, progress: int) -> None:
    agent = AGENTS_REGISTRY.get(agent_id)
    if agent:
        agent.status = status
        agent.last_action = action
        agent.progress = progress
    await manager.broadcast(f"[{agent_id}] {action}")


def parse_severity(value: str) -> RiskLevel:
    mapping = {
        "critical": RiskLevel.CRITICAL,
        "high": RiskLevel.HIGH,
        "medium": RiskLevel.MEDIUM,
        "low": RiskLevel.LOW,
        "info": RiskLevel.INFO,
    }
    return mapping.get((value or "medium").lower(), RiskLevel.MEDIUM)


def add_finding(
    *,
    title: str,
    description: str,
    severity: str,
    affected_asset: str,
    discovered_by: str,
    recommendation: str,
    domain: SecurityDomain = SecurityDomain.WEB_APP,
    cve_id: Optional[str] = None,
    remediation_details: str = "No live change applied. Recorded for analyst review.",
) -> Finding:
    finding = Finding(
        id=str(utcnow().timestamp()).replace(".", "")[-10:],
        domain=domain,
        title=title,
        description=description,
        severity=parse_severity(severity),
        affected_asset=affected_asset,
        cve_id=cve_id,
        discovered_by=discovered_by,
        recommendation=recommendation,
        remediation_status=RemediationStatus.REQUIRES_HUMAN,
        remediation_details=remediation_details,
        timestamp=utcnow(),
    )
    STORED_FINDINGS.append(finding)
    return finding


def finding_dump(finding: Finding) -> Dict[str, Any]:
    return finding.model_dump()
