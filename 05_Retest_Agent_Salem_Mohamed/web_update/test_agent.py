"""
test_agent.py
-------------
Comprehensive unit and integration tests for the SentinelX Retest Agent (Web Update).
Tests:
  1. Input validation (Web & Network task inputs).
  2. Deterministic Web capabilities (HTTP, Health, Auth, Security Headers).
  3. Contract rule enforcement (Downgrades, Twin vs Real, Functional checks).
  4. End-to-end task execution with Mock Gemini client.
"""

from __future__ import annotations

import http.server
import json
import threading
from typing import Any, Dict

from agent import RetestAgent, RetestAgentError
from gemini_client import GeminiClient
from schemas import (
    CommonOutput,
    EnvironmentKind,
    GateType,
    RetestInput,
    TaskStatus,
    Verdict,
    VerificationResult,
)
import capability_registry


# --------------------------------------------------------------------------- #
# Simple In-Memory Mock Server for Deterministic Web Testing
# --------------------------------------------------------------------------- #

class MockHttpHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            self.wfile.write(b'{"status": "UP"}')
        elif "/profile" in self.path:
            auth = self.headers.get("Authorization", "")
            if "alice" in auth:
                # Legitimate user profile
                if "' or " in self.path.lower() or "%27" in self.path.lower():
                    # Malicious query string rejected by input validator
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": "Invalid character in parameter"}')
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"user_id": "1042", "username": "alice"}')
            else:
                # Unauthorized request
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Forbidden: Tenant mismatch"}')
        else:
            self.send_response(404)
            self.end_headers()

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, format, *args):
        pass  # Suppress console log spam during testing


def start_mock_server() -> tuple[http.server.HTTPServer, int]:
    server = http.server.HTTPServer(("127.0.0.1", 0), MockHttpHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


# --------------------------------------------------------------------------- #
# Mock Gemini Client for Contract & Pipeline Testing
# --------------------------------------------------------------------------- #

class MockGeminiClient(GeminiClient):
    def __init__(self, mock_response: Dict[str, Any]):
        self.mock_response = mock_response

    def generate_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        return self.mock_response


# --------------------------------------------------------------------------- #
# Test Cases
# --------------------------------------------------------------------------- #

def test_web_input_validation():
    print("[*] Testing Web input validation...")
    with open("example_web_input.json", "r", encoding="utf-8") as f:
        data = json.load(f)
    validated = RetestInput.model_validate(data)
    assert validated.common.workspace_id == "ws-web-77777777-7777-7777-7777-777777777777"
    assert validated.role_input.target_category.value == "WEB"
    assert len(validated.role_input.related_variations) == 2
    print("    -> PASS: Web input schema validates correctly.")


def test_network_input_validation():
    print("[*] Testing Network input validation...")
    with open("example_network_input.json", "r", encoding="utf-8") as f:
        data = json.load(f)
    validated = RetestInput.model_validate(data)
    assert validated.role_input.target_category.value == "NETWORK"
    print("    -> PASS: Network input schema validates correctly.")


def test_web_capabilities(server_port: int):
    print("[*] Testing deterministic Web capabilities against local test server...")
    base_url = f"http://127.0.0.1:{server_port}"
    access_ctx = {
        "base_url": base_url,
        "auth_headers": {"Authorization": "Bearer token-alice"},
    }

    # 1. Health check
    res_health = capability_registry.execute(
        "web.service_health_check@v1",
        {"url": f"{base_url}/health"},
        access_ctx,
    )
    assert res_health.outcome == "PASS", f"Health check failed: {res_health.detail}"

    # 2. Legitimate HTTP request check
    res_legit = capability_registry.execute(
        "web.http_request_check@v1",
        {
            "url": f"{base_url}/profile",
            "method": "GET",
            "expected_status_codes": [200],
            "expected_strings": ["alice"],
        },
        access_ctx,
    )
    assert res_legit.outcome == "PASS", f"Legitimate check failed: {res_legit.detail}"

    # 3. Vulnerability reproduction check (Attack probe: expect 400 Bad Request)
    res_probe = capability_registry.execute(
        "web.vuln_retest_check@v1",
        {
            "url": f"{base_url}/profile",
            "method": "GET",
            "parameter_name": "id",
            "payload": "1' OR '1'='1",
            "location": "query",
            "acceptable_statuses": [400, 403],
        },
        access_ctx,
    )
    assert res_probe.outcome == "NOT_REPRODUCIBLE", f"Probe failed: {res_probe.detail}"

    # 4. Auth boundary check
    res_auth = capability_registry.execute(
        "web.auth_access_check@v1",
        {
            "url": f"{base_url}/profile",
            "method": "GET",
            "unauthorized_headers": {"Authorization": "Bearer token-unauthorized-user"},
            "legitimate_headers": {"Authorization": "Bearer token-alice"},
        },
        access_ctx,
    )
    assert res_auth.outcome == "PASS", f"Auth check failed: {res_auth.detail}"

    # 5. Security headers check
    res_headers = capability_registry.execute(
        "web.security_headers_check@v1",
        {
            "url": f"{base_url}/health",
            "required_headers": ["X-Content-Type-Options", "Strict-Transport-Security"],
        },
        access_ctx,
    )
    assert res_headers.outcome == "PASS", f"Headers check failed: {res_headers.detail}"

    print("    -> PASS: All Web capability tests passed deterministically.")


def test_contract_rules_downgrade():
    print("[*] Testing contract enforcement rule downgrades...")
    with open("example_web_input.json", "r", encoding="utf-8") as f:
        task_input_data = json.load(f)

    # Simulated model output claiming PASS without running security checks
    flawed_draft = {
        "common_output": {
            "status": "DONE",
            "artifact_refs": [],
            "evidence_refs": [],
            "proposed_actions": [],
            "assumptions": [],
            "coverage_gaps": [],
            "required_gate": None,
            "concise_rationale": "Model claims everything is fine",
            "next_objective": None,
        },
        "verification_result": {
            "verification_plan": [],
            "security_check_results": [],  # Empty!
            "variation_check_results": [],
            "functional_check_results": [],
            "control_and_health_results": [],
            "tested_state_ref": "web-build-sha-8f4b21d",
            "verdict": "PASS",
            "verdict_reason": "Model assumed it passed",
            "closure_recommendation": "Close finding",
        },
    }

    mock_client = MockGeminiClient(flawed_draft)
    agent = RetestAgent(gemini_client=mock_client)
    result = agent.handle_task(task_input_data)

    vr = result["verification_result"]
    assert vr["verdict"] == "INCONCLUSIVE", f"Expected INCONCLUSIVE, got {vr['verdict']}"
    assert "Overridden from PASS" in vr["verdict_reason"]
    print("    -> PASS: Missing checks correctly forced verdict downgrade to INCONCLUSIVE.")


def test_twin_environment_cannot_close_real():
    print("[*] Testing Twin environment closure restriction...")
    with open("example_web_input.json", "r", encoding="utf-8") as f:
        task_input_data = json.load(f)

    task_input_data["common"]["environment_kind"] = "TWIN"

    full_pass_draft = {
        "common_output": {
            "status": "DONE",
            "artifact_refs": ["art-01"],
            "evidence_refs": ["ev-01"],
            "proposed_actions": [],
            "assumptions": [],
            "coverage_gaps": [],
            "required_gate": None,
            "concise_rationale": "Twin tests passed",
            "next_objective": None,
        },
        "verification_result": {
            "verification_plan": [
                {
                    "check_id": "c1",
                    "registered_capability_id": "web.vuln_retest_check@v1",
                    "prerequisites": [],
                    "independently_grounded_expectation": "Blocked",
                }
            ],
            "security_check_results": [
                {"check_id": "c1", "description": "probe", "outcome": "NOT_REPRODUCIBLE"}
            ],
            "variation_check_results": [
                {"check_id": "v1", "description": "var", "outcome": "NOT_REPRODUCIBLE"}
            ],
            "functional_check_results": [
                {"check_id": "f1", "description": "func", "outcome": "PASS"}
            ],
            "control_and_health_results": [
                {"item": "health", "status": "HEALTHY"}
            ],
            "tested_state_ref": "web-build-sha-8f4b21d",
            "verdict": "PASS",
            "verdict_reason": "All checks passed in staging twin",
            "closure_recommendation": "Close this finding immediately",
        },
    }

    mock_client = MockGeminiClient(full_pass_draft)
    agent = RetestAgent(gemini_client=mock_client)
    result = agent.handle_task(task_input_data)

    co = result["common_output"]
    vr = result["verification_result"]
    assert co["required_gate"] == "REVIEW", "Gate should be REVIEW for TWIN environment"
    assert co["status"] == "NEEDS_REVIEW"
    assert "Closure NOT recommended" in vr["closure_recommendation"]
    print("    -> PASS: TWIN environment correctly prevented from closing REAL finding.")


def main():
    print("=================================================================")
    print("   Running Retest Agent (Web Update) Test Suite")
    print("=================================================================")

    server, port = start_mock_server()
    try:
        test_web_input_validation()
        test_network_input_validation()
        test_web_capabilities(port)
        test_contract_rules_downgrade()
        test_twin_environment_cannot_close_real()
        print("=================================================================")
        print("   ALL TESTS PASSED SUCCESSFULLY (100% PASS RATE)!")
        print("=================================================================")
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
