"""
LangGraph & Google-GenAI Tool Bridge (`twin_bridge.py`)
Connects the LangGraph Orchestrator and Agents (Discovery, Assessment, Guidance Patch)
to the isolated Network & Black-Box Web Digital Twin Runtime Gateway (`http://127.0.0.1:8090`).
Uses built-in Python 3 inside `twin_agent_runner` so it works 100% offline inside `internal: true` Docker networks.
"""

import uuid
from typing import Any, Dict, List, Optional
import requests

TWIN_GATEWAY_URL = "http://127.0.0.1:8090"
DEFAULT_WEB_TWIN_IP = "10.250.1.20"
DEFAULT_WEB_TWIN_PORT = 8080


def spin_up_web_twin(
    target_url: str = "https://ibrahim06.dev",
    workspace_id: str = "ibrahim06-ws",
    run_id: str = "run-001",
    max_pages: int = 15,
) -> Dict[str, Any]:
    """
    Called by the LangGraph Orchestrator at the start of a workflow run.
    Captures `target_url` in Black-Box mode (excluding sensitive routes) and deploys
    the isolated Web Twin container (`10.250.1.20:8080`) + `twin_agent_runner`.
    """
    resp = requests.post(
        f"{TWIN_GATEWAY_URL}/twin/spin-up",
        json={
            "workspace_id": workspace_id,
            "run_id": run_id,
            "scan_now": False,
            "web_url": target_url,
            "max_web_pages": max_pages,
        },
        timeout=120,
    )
    resp.raise_for_status()
    return resp.json()


def run_web_twin_tool(
    environment_id: str,
    agent_role: str,
    command: str,
    task_id: Optional[str] = None,
    target_ip: str = DEFAULT_WEB_TWIN_IP,
    allowed_ports: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """
    LangGraph / Gemini Function-Calling Tool:
    Executes a Python or shell web-analysis command inside the isolated
    `twin_agent_runner` container strictly scoped to `10.250.1.20:8080`.
    """
    actual_task_id = task_id or f"{agent_role}-{uuid.uuid4().hex[:8]}"
    resp = requests.post(
        f"{TWIN_GATEWAY_URL}/twin/execute",
        json={
            "workspace_id": "ibrahim06-ws",
            "run_id": "run-001",
            "task_id": actual_task_id,
            "environment_id": environment_id,
            "environment_kind": "TWIN",
            "agent_role": agent_role,
            "command": command,
            "scope": {
                "allowed_ips": [target_ip],
                "allowed_ports": allowed_ports or [DEFAULT_WEB_TWIN_PORT],
            },
        },
        timeout=120,
    )
    resp.raise_for_status()
    return resp.json()


def fetch_web_twin_manifest(
    environment_id: str,
    task_id: str = "disc-manifest",
) -> Dict[str, Any]:
    """
    Discovery Agent Tool:
    Retrieves the captured routes, forms, and metadata manifest from the isolated
    Web Twin (`http://10.250.1.20:8080/__twin_manifest__`) using built-in Python urllib.
    """
    py_cmd = (
        "python3 -c \"import urllib.request; "
        "print(urllib.request.urlopen('http://10.250.1.20:8080/__twin_manifest__').read().decode())\""
    )
    return run_web_twin_tool(
        environment_id=environment_id,
        agent_role="discovery",
        task_id=task_id,
        command=py_cmd,
        target_ip=DEFAULT_WEB_TWIN_IP,
        allowed_ports=[DEFAULT_WEB_TWIN_PORT],
    )


def inspect_web_route_headers_and_html(
    environment_id: str,
    route_path: str = "/",
    agent_role: str = "assessment",
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Assessment / Discovery Agent Tool:
    Fetches full HTTP response status, headers, and HTML body for a specific captured route
    inside the isolated Web Twin (`http://10.250.1.20:8080{route_path}`) using built-in Python.
    """
    clean_path = route_path if route_path.startswith("/") else f"/{route_path}"
    py_cmd = (
        "python3 -c \"import urllib.request, json; "
        f"r = urllib.request.urlopen('http://10.250.1.20:8080{clean_path}'); "
        "print(json.dumps({'status': r.status, 'headers': dict(r.headers), 'html_preview': r.read(4000).decode('utf-8', 'replace')}, indent=2))\""
    )
    return run_web_twin_tool(
        environment_id=environment_id,
        agent_role=agent_role,
        task_id=task_id,
        command=py_cmd,
        target_ip=DEFAULT_WEB_TWIN_IP,
        allowed_ports=[DEFAULT_WEB_TWIN_PORT],
    )