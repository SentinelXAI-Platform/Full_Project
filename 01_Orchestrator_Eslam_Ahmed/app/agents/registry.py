from typing import Dict, List, Any
import asyncio
from datetime import datetime
from app.schemas.assessment import AgentInfo, AgentTeam, AgentStatus, Finding, RiskLevel, SecurityDomain

# SentinelX AI - 6-Agent MVP Architecture (MVb Specification)
# Agents: Orchestrator, Discovery, Pentesting, Patch, Retest, Reporting & Memory
AGENTS_REGISTRY: Dict[str, AgentInfo] = {
    # --- Agent 01: Orchestrator ---
    "orchestrator": AgentInfo(
        agent_id="orchestrator",
        name="Orchestrator 🧠",
        role="Planning & Coordination",
        team=AgentTeam.BRAIN,
        description="Coordinates roles, prepares handoffs and revises the plan. Owners: Islam + Aya"
    ),

    # --- Agent 02: Discovery ---
    "discovery": AgentInfo(
        agent_id="discovery",
        name="Discovery Agent 🔍",
        role="Asset Discovery",
        team=AgentTeam.RED_TEAM,
        description="Builds a sourced inventory of assets, services and available context. Owner: Shaaban"
    ),

    # --- Agent 03: Pentesting ---
    "pentesting": AgentInfo(
        agent_id="pentesting",
        name="Pentesting Agent 🔴",
        role="Vulnerability Testing",
        team=AgentTeam.RED_TEAM,
        description="Researches issues, forms hypotheses, chooses checks and interprets evidence. Owner: Ibrahim"
    ),

    # --- Agent 04: Patch ---
    "patch": AgentInfo(
        agent_id="patch",
        name="Patch Agent �️",
        role="Remediation Planning",
        team=AgentTeam.BLUE_TEAM,
        description="Prepares a version-bound change that addresses the root cause. Owner: Youssef"
    ),

    # --- Agent 05: Retest ---
    "retest": AgentInfo(
        agent_id="retest",
        name="Retest Agent ✅",
        role="Verification",
        team=AgentTeam.BLUE_TEAM,
        description="Independently verifies security, related variations and normal operation. Owner: Salem"
    ),

    # --- Agent 06: Reporting & Memory ---
    "reporting": AgentInfo(
        agent_id="reporting",
        name="Reporting & Memory Agent 📊",
        role="Reporting & Knowledge",
        team=AgentTeam.GOVERNANCE,
        description="Produces traceable reports and reviewed reusable knowledge. Owner: Bakry"
    ),
}

# Shared Storage for Live Assessment Runs & Findings
STORED_FINDINGS: List[Finding] = []
ACTIVE_ASSESSMENT: Dict[str, Any] = {
    "id": None,
    "status": "idle",
    "target": None,
    "domain": None,
    "current_step": "Waiting for Assessment Trigger"
}

def register_team_agent(agent_info: AgentInfo):
    """Allows teammates to dynamically register custom agents into the platform."""
    AGENTS_REGISTRY[agent_info.agent_id] = agent_info

def reset_agent_statuses():
    for agent in AGENTS_REGISTRY.values():
        agent.status = AgentStatus.IDLE
        agent.last_action = "Ready for execution"
        agent.progress = 0
