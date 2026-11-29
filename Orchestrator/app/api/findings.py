from fastapi import APIRouter
from typing import List
from app.schemas.assessment import Finding
from app.agents.registry import STORED_FINDINGS

router = APIRouter(prefix="/findings", tags=["Findings"])

@router.get("", response_model=List[Finding])
def get_findings():
    """Returns list of findings discovered during security assessment."""
    return STORED_FINDINGS
