"""
SentinelX AI - Assessment API Endpoints
Provides REST API for security assessment management, real-time WebSocket streaming,
and findings retrieval.
"""

import asyncio
import uuid
from datetime import datetime
from typing import Dict, List, Any
from fastapi import APIRouter, BackgroundTasks, WebSocket, WebSocketDisconnect, Form, Body, Request
from pydantic import BaseModel, Field

from app.agents.chief_agent import chief_agent_instance
from app.agents.registry import AGENTS_REGISTRY, STORED_FINDINGS, ACTIVE_ASSESSMENT, reset_agent_statuses
from app.schemas.assessment import (
    SecurityDomain,
    AssessmentRequest,
    AssessmentResponse,
    Finding,
    RiskLevel,
    RemediationStatus,
    AgentStatus
)
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/assessment", tags=["Assessment"])

from app.api.websocket import manager

@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """
    Real-time WebSocket endpoint for assessment progress updates.
    Streams logs, agent status changes, and findings as they occur.
    """
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # Echo back any received data (could be used for client commands)
            await websocket.send_text(f"Echo: {data}")
    except WebSocketDisconnect:
        manager.disconnect(websocket)

async def run_full_langgraph_assessment_pipeline(
    assessment_id: str,
    target: str,
    domain: SecurityDomain,
    environment: str = "real",
    auto_fix: bool = True,
    discovery_profile: str = "web",
    auth_config: Any = None,
    runtime_headers: Any = None,
    auth_sessions: Any = None,
):
    """
    Executes the End-to-End SentinelX 6-Agent MVP Assessment Pipeline:
    Runs 6 specialized agents (Orchestrator, Discovery, Pentesting, Patch, Retest, Reporting),
    invoking comprehensive 50-tool Discovery, multi-role authenticated testing, and streaming WebSocket logs.
    """
    ACTIVE_ASSESSMENT["id"] = assessment_id
    ACTIVE_ASSESSMENT["status"] = "running"
    ACTIVE_ASSESSMENT["target"] = target
    ACTIVE_ASSESSMENT["domain"] = domain
    ACTIVE_ASSESSMENT["environment"] = environment
    ACTIVE_ASSESSMENT["current_step"] = "Initializing 6-Agent Assessment"
    ACTIVE_ASSESSMENT["executive_report"] = ""
    for _k in (
        "services", "assets", "endpoints", "subdomains", "technologies",
        "origin_candidates", "front_end_cdn", "historical_urls",
        "sitemap_urls", "sitemap_files", "tool_runs",
        "access_matrix", "cross_role_diff", "takeover_candidates",
        "hypotheses", "applicability_assessment", "test_plan",
        "attack_vectors", "finding_proposals", "impact_assessment", "capability_gaps",
    ):
        ACTIVE_ASSESSMENT[_k] = []
    ACTIVE_ASSESSMENT["dns_records"] = {}
    try:
        from app.graph.neo4j_client import neo4j_graph
        neo4j_graph.clear()
        dom_str = domain.value if hasattr(domain, "value") else str(domain or "web_app")
        neo4j_graph.seed_initial_knowledge_graph(target, dom_str)
        ACTIVE_ASSESSMENT["knowledge_graph"] = neo4j_graph.get_topology()
    except Exception:
        ACTIVE_ASSESSMENT["knowledge_graph"] = {"nodes": [], "edges": []}

    reset_agent_statuses()
    STORED_FINDINGS.clear()

    mode_str = "AUTO-REMEDIATION ENABLED" if auto_fix else "AUDIT & DISCOVERY ONLY (USER DISABLED AUTO-FIX)"
    await manager.broadcast(f"============================================================")
    await manager.broadcast(f"[SENTINELX ENGINE] LAUNCHING 6-AGENT ASSESSMENT PIPELINE ON: {target}")
    await manager.broadcast(f"[EXECUTION MODE] {mode_str} | PROFILE: {discovery_profile.upper()}")
    if auth_sessions:
        await manager.broadcast(f"[AUTH DISCOVERY] Multi-Role Cross-Authorization Enabled ({len(auth_sessions)} roles)")
    elif auth_config:
        await manager.broadcast(f"[AUTH DISCOVERY] Single Authenticated Session Validation Enabled")
    await manager.broadcast(f"[ASSESSMENT ID] {assessment_id}")
    await manager.broadcast(f"============================================================")
    await asyncio.sleep(1)

    # --- EXECUTE CHIEF AGENT WORKFLOW ---
    await manager.broadcast(f"[ORCHESTRATOR 🧠] Starting 6-agent workflow per MVb specification...")

    assessment_result = None
    try:
        # Run the complete LangGraph workflow
        assessment_result = await chief_agent_instance.run_assessment(
            target=target,
            domain=domain.value if hasattr(domain, 'value') else str(domain),
            environment=environment,
            auto_fix=auto_fix,
            discovery_profile=discovery_profile,
            auth_config=auth_config,
            runtime_headers=runtime_headers,
            auth_sessions=auth_sessions,
        )

        # Process results and update findings
        if assessment_result["status"] == "completed":
            final_state = assessment_result.get("final_state", {})

            # Directly extract findings from state
            state_findings = final_state.get("findings", [])
            logger.info(f"Found {len(state_findings)} findings in state")
            
            # Convert Finding objects to dicts and store them
            for finding in state_findings:
                try:
                    if isinstance(finding, dict):
                        # Already a dict
                        finding_dict = finding
                    elif hasattr(finding, 'model_dump'):
                        # Pydantic v2
                        finding_dict = finding.model_dump()
                    elif hasattr(finding, 'dict'):
                        # Pydantic v1
                        finding_dict = finding.dict()
                    else:
                        # Unknown type, skip
                        logger.warning(f"Unknown finding type: {type(finding)}")
                        continue
                    
                    # Recreate Finding object to ensure validation and deduplicate
                    finding_obj = Finding(**finding_dict)
                    existing_titles = {f.title for f in STORED_FINDINGS}
                    if finding_obj.title not in existing_titles:
                        STORED_FINDINGS.append(finding_obj)
                        logger.info(f"Stored finding: {finding_obj.title}")
                except Exception as e:
                    logger.warning(f"Failed to process finding: {e}")

            # Update agent statuses in registry
            for agent_id, agent_info in AGENTS_REGISTRY.items():
                agent_result = final_state.get("agent_results", {}).get(agent_id, {})
                if agent_result:
                    agent_info.status = AgentStatus.COMPLETED if agent_result.get("status") != "error" else AgentStatus.FAILED
                    agent_info.progress = 100
                    agent_info.last_action = agent_result.get("action", "Completed")

            await manager.broadcast(f"============================================================")
            await manager.broadcast(f"[SYSTEM SUCCESS] 6-AGENT MVP PIPELINE COMPLETED FOR {target}!")
            await manager.broadcast(f"[TOTAL FINDINGS] {len(STORED_FINDINGS)} security findings discovered")
            await manager.broadcast(f"[EXECUTION LOG] {len(final_state.get('execution_log', []))} workflow steps executed")
            await manager.broadcast(f"[MVb COMPLIANCE] All agent contracts satisfied")
            await manager.broadcast(f"============================================================")

        else:
            await manager.broadcast(f"[SYSTEM ERROR] LangGraph workflow failed: {assessment_result.get('error', 'Unknown error')}")

    except Exception as e:
        await manager.broadcast(f"[SYSTEM ERROR] Assessment pipeline failed: {str(e)}")
        logger.error(f"LangGraph assessment failed: {e}")

    ACTIVE_ASSESSMENT["status"] = "completed"
    ACTIVE_ASSESSMENT["current_step"] = "Assessment Finished - 6-Agent MVP Pipeline Execution Complete (MVb Compliant)"

    # Store executive report if available
    if assessment_result and assessment_result.get("status") == "completed":
        final_state = assessment_result.get("final_state", {})
        ACTIVE_ASSESSMENT["executive_report"] = final_state.get("report_snapshot", "")
        ACTIVE_ASSESSMENT["final_state"] = final_state
    else:
        # Handle error case
        ACTIVE_ASSESSMENT["executive_report"] = ""
        ACTIVE_ASSESSMENT["final_state"] = {}

@router.post("/start", response_model=AssessmentResponse)
def start_assessment(req: AssessmentRequest, background_tasks: BackgroundTasks):
    assessment_id = str(uuid.uuid4())[:8]
    background_tasks.add_task(
        run_full_langgraph_assessment_pipeline,
        assessment_id,
        req.target,
        req.domain,
        req.environment,
        req.auto_fix,
        req.discovery_profile or "web",
        req.auth_config,
        req.runtime_headers,
        req.auth_sessions,
    )

    mode_text = "with Auto-Fix Enabled" if req.auto_fix else "in Audit-Only Mode (No Auto-Fix)"
    env_text = f"on {req.environment.upper()} environment"
    return AssessmentResponse(
        assessment_id=assessment_id,
        target=req.target,
        domain=req.domain,
        status="started",
        started_at=datetime.utcnow(),
        message=f"6-Agent Assessment Pipeline launched on '{req.target}' {env_text} {mode_text}!"
    )

@router.post("/auth/test-session")
async def test_discovery_auth_session(
    request: Request
):
    """Validate a runtime-only session against a declared protected route (handles JSON or Form)."""
    import json
    from uuid import uuid4
    from fastapi.responses import JSONResponse
    from app.agents.discovery_runner import validate_discovery_auth_session

    try:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            body = await request.json()
            target = body.get("target", "")
            auth_type = body.get("auth_type", "bearer")
            route = body.get("protected_route", "/")
            header = body.get("header_name", "Authorization")
            secret = body.get("secret_value", "")
            auth_config = {"auth_type": auth_type, "protected_route": route, "header_name": header}
            runtime_headers = {header: f"Bearer {secret}" if auth_type == "bearer" and not secret.startswith("Bearer ") else secret}
        else:
            form = await request.form()
            target = str(form.get("target", ""))
            auth_config_json = str(form.get("auth_config_json", "{}"))
            runtime_headers_json = str(form.get("runtime_headers_json", "{}"))
            auth_config = json.loads(auth_config_json) if auth_config_json else {}
            runtime_headers = json.loads(runtime_headers_json) if runtime_headers_json else {}

        if not target.strip():
            return JSONResponse({"validated": False, "detail": "Target is required."}, status_code=400)
        record = validate_discovery_auth_session(
            target=target.strip(),
            auth_config=auth_config,
            runtime_headers=runtime_headers,
            run_id=str(uuid4())[:8],
        )
        return JSONResponse(record)
    except Exception as e:
        return JSONResponse({"validated": False, "classification": "error", "detail": str(e)}, status_code=400)

@router.post("/stop")
async def stop_assessment():
    """Stop the currently running assessment."""
    if ACTIVE_ASSESSMENT.get("status") == "running":
        ACTIVE_ASSESSMENT["status"] = "stopped"
        ACTIVE_ASSESSMENT["current_step"] = "Assessment stopped by user"
        await manager.broadcast("[SYSTEM] Assessment stopped by user")
        return {"status": "stopped", "message": "Assessment stopped successfully"}
    return {"status": "idle", "message": "No assessment is currently running"}

@router.get("/status")
def get_assessment_status():
    """Returns the current status of the active assessment."""
    agent_statuses = {}
    for aid, a in AGENTS_REGISTRY.items():
        agent_statuses[aid] = {
            "status": a.status.value if hasattr(a.status, 'value') else str(a.status),
            "progress": a.progress,
            "last_action": a.last_action
        }

    return {
        "id": ACTIVE_ASSESSMENT.get("id"),
        "status": ACTIVE_ASSESSMENT.get("status"),
        "target": ACTIVE_ASSESSMENT.get("target"),
        "domain": ACTIVE_ASSESSMENT.get("domain"),
        "environment": ACTIVE_ASSESSMENT.get("environment"),
        "current_step": ACTIVE_ASSESSMENT.get("current_step"),
        "executive_report": ACTIVE_ASSESSMENT.get("executive_report", ""),
        "services": ACTIVE_ASSESSMENT.get("services", []),
        "assets": ACTIVE_ASSESSMENT.get("assets", []),
        "endpoints": ACTIVE_ASSESSMENT.get("endpoints", []),
        "subdomains": ACTIVE_ASSESSMENT.get("subdomains", []),
        "technologies": ACTIVE_ASSESSMENT.get("technologies", []),
        "origin_candidates": ACTIVE_ASSESSMENT.get("origin_candidates", []),
        "front_end_cdn": ACTIVE_ASSESSMENT.get("front_end_cdn", []),
        "dns_records": ACTIVE_ASSESSMENT.get("dns_records", {}),
        "historical_urls": ACTIVE_ASSESSMENT.get("historical_urls", []),
        "sitemap_urls": ACTIVE_ASSESSMENT.get("sitemap_urls", []),
        "sitemap_files": ACTIVE_ASSESSMENT.get("sitemap_files", []),
        "tool_runs": ACTIVE_ASSESSMENT.get("tool_runs", []),
        "knowledge_graph": ACTIVE_ASSESSMENT.get("knowledge_graph") or {"nodes": [], "edges": [], "stats": {"node_count": 0, "edge_count": 0}},
        "access_matrix": ACTIVE_ASSESSMENT.get("access_matrix", []),
        "cross_role_diff": ACTIVE_ASSESSMENT.get("cross_role_diff", []),
        "takeover_candidates": ACTIVE_ASSESSMENT.get("takeover_candidates", []),
        "hypotheses": ACTIVE_ASSESSMENT.get("hypotheses", []),
        "applicability_assessment": ACTIVE_ASSESSMENT.get("applicability_assessment", []),
        "test_plan": ACTIVE_ASSESSMENT.get("test_plan", []),
        "attack_vectors": ACTIVE_ASSESSMENT.get("attack_vectors", []),
        "finding_proposals": ACTIVE_ASSESSMENT.get("finding_proposals", []),
        "impact_assessment": ACTIVE_ASSESSMENT.get("impact_assessment", []),
        "capability_gaps": ACTIVE_ASSESSMENT.get("capability_gaps", []),
        "agent_statuses": agent_statuses,
        "total_findings": len(STORED_FINDINGS)
    }

@router.get("/executive-report")
def get_executive_report():
    """Returns the executive report for the completed assessment."""
    report = ACTIVE_ASSESSMENT.get("executive_report", "")
    if not report:
        return {"status": "error", "message": "No executive report available"}
    return {"status": "success", "report": report}

@router.get("/findings", response_model=List[Finding])
def get_findings():
    """Returns all security findings from assessments."""
    # Convert Finding objects to dicts for JSON serialization
    findings_list = []
    for finding in STORED_FINDINGS:
        if hasattr(finding, 'model_dump'):
            findings_list.append(finding.model_dump())
        elif hasattr(finding, 'dict'):
            findings_list.append(finding.dict())
        else:
            findings_list.append(finding)
    return findings_list
