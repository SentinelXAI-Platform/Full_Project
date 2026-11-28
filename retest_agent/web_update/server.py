"""
server.py
---------
FastAPI service exposing the SentinelX Retest Agent (Web & Network).

Endpoints:
    POST /v1/retest/run         - Executes verification reasoning and rule enforcement
    POST /v1/retest/execute     - Dispatches deterministic capability checks
    GET  /capabilities          - Lists registered Web and Network capabilities
    GET  /health                - Service health status
"""

from __future__ import annotations

from typing import Any, Dict, List
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from agent import RetestAgent, RetestAgentError
import capability_registry

app = FastAPI(
    title="SentinelX Retest Agent (Web & Network)",
    version="2.0-web",
    description="Automated retesting and verification service for Web and Network security findings."
)
_agent = RetestAgent()


@app.post("/v1/retest/run")
async def run_retest(task_input: Dict[str, Any]) -> JSONResponse:
    """Runs the full retest verification pipeline."""
    try:
        result = _agent.handle_task(task_input)
    except RetestAgentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return JSONResponse(content=result)


@app.post("/v1/retest/execute")
async def execute_checks(payload: Dict[str, Any]) -> JSONResponse:
    """Dispatches deterministic registered capabilities."""
    task_input = payload.get("task_input", {})
    actions = payload.get("actions", [])
    try:
        results = _agent.execute_capabilities(task_input, actions)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(content={"results": results})


@app.get("/capabilities")
async def list_capabilities() -> Dict[str, List[str]]:
    """Returns all registered capability identifiers."""
    return {"registered_capabilities": list(capability_registry.REGISTRY.keys())}


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "agent": "retest-agent",
        "version": "2.0-web",
        "supported_targets": ["WEB", "NETWORK", "HYBRID"],
    }
