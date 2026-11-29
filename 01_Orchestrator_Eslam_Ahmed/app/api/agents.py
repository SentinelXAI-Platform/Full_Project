from fastapi import APIRouter
from typing import List
from app.schemas.assessment import AgentInfo
from app.agents.registry import AGENTS_REGISTRY

router = APIRouter(prefix="/agents", tags=["Agents"])

@router.get("", response_model=List[AgentInfo])
def get_all_agents():
    """Returns dynamic registry of all 12+ SentinelX AI Agents across Red Team, Blue Team, and Brain."""
    return list(AGENTS_REGISTRY.values())
