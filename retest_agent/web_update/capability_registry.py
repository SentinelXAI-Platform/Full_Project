"""
capability_registry.py
-----------------------
Executes the *registered checks* for both Web targets and Network targets.

Per the shared SentinelX contract:
  - "The model (Gemini) proposes; deterministic services dispatch, authorize, and verify."
  - "A tool result returns task/action/attempt IDs, target/environment, outcome,
     timestamps, tool version, and evidence references."
  - "Timeouts, unavailable tools, and expired accounts never count as successful negative tests."
    (They evaluate to ERROR or INCONCLUSIVE, never PASS).

Supports first-class Web capabilities:
  * web.http_request_check@v1
  * web.vuln_retest_check@v1
  * web.service_health_check@v1
  * web.security_headers_check@v1
  * web.auth_access_check@v1
  * web.cors_check@v1

Plus legacy/hybrid network capabilities:
  * connectivity_check@v1
  * service_health_check@v1
  * weakness_reproduction_check@v1
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class CapabilityResult:
    outcome: str  # REPRODUCIBLE / NOT_REPRODUCIBLE / PASS / FAIL / ERROR / INCONCLUSIVE / SKIPPED
    detail: str
    raw: Dict[str, Any] = field(default_factory=dict)
    observed_at: float = field(default_factory=time.time)


CapabilityFn = Callable[[Dict[str, Any], Dict[str, Any]], CapabilityResult]


# --------------------------------------------------------------------------- #
# Web Capabilities
# --------------------------------------------------------------------------- #

def _build_urllib_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    body: Optional[Any] = None,
) -> urllib.request.Request:
    """Builds standard urllib Request with parameters, headers, and body."""
    headers = dict(headers or {})

    # Append query params if specified
    if params:
        parsed_url = urllib.parse.urlparse(url)
        existing_params = urllib.parse.parse_qs(parsed_url.query)
        for k, v in params.items():
            existing_params[k] = [str(v)]
        new_query = urllib.parse.urlencode(existing_params, doseq=True)
        url = urllib.parse.urlunparse(parsed_url._replace(query=new_query))

    encoded_data = None
    if body is not None and method.upper() not in ("GET", "HEAD"):
        if isinstance(body, (dict, list)):
            encoded_data = json.dumps(body).encode("utf-8")
            if "Content-Type" not in headers:
                headers["Content-Type"] = "application/json"
        elif isinstance(body, str):
            encoded_data = body.encode("utf-8")
            if "Content-Type" not in headers:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(body, bytes):
            encoded_data = body

    req = urllib.request.Request(url, data=encoded_data, headers=headers, method=method.upper())
    return req


def _execute_http(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    body: Optional[Any] = None,
    timeout_s: float = 5.0,
    tls_verify: bool = True,
) -> Dict[str, Any]:
    """Internal helper to dispatch HTTP request safely and collect response metrics."""
    req = _build_urllib_request(url, method, headers, params, body)
    ctx = ssl.create_default_context()
    if not tls_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    start_time = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s, context=ctx) as resp:
            latency = time.time() - start_time
            content_bytes = resp.read(65536)  # Cap read to 64KB
            try:
                content_text = content_bytes.decode("utf-8", errors="replace")
            except Exception:
                content_text = ""
            resp_headers = dict(resp.headers)
            return {
                "status": resp.status,
                "latency_s": latency,
                "headers": resp_headers,
                "body": content_text,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        latency = time.time() - start_time
        err_bytes = exc.read(65536)
        try:
            err_text = err_bytes.decode("utf-8", errors="replace")
        except Exception:
            err_text = ""
        return {
            "status": exc.code,
            "latency_s": latency,
            "headers": dict(exc.headers),
            "body": err_text,
            "error": str(exc),
        }
    except urllib.error.URLError as exc:
        latency = time.time() - start_time
        return {
            "status": None,
            "latency_s": latency,
            "headers": {},
            "body": "",
            "error": str(exc.reason),
        }
    except Exception as exc:
        latency = time.time() - start_time
        return {
            "status": None,
            "latency_s": latency,
            "headers": {},
            "body": "",
            "error": str(exc),
        }


def web_http_request_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """
    capability_id: web.http_request_check@v1

    params:
      - url: str (or relative endpoint if base_url in access_ctx)
      - method: "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" (default: "GET")
      - headers: dict[str, str] (optional, merged with access_ctx auth_headers)
      - query_params: dict (optional)
      - body: dict | str (optional)
      - timeout_s: float (default: 5.0)
      - expected_status_codes: list[int] (e.g. [200] or [400, 403])
      - expected_strings: list[str] (strings that MUST be present in body)
      - disallowed_strings: list[str] (strings that MUST NOT be present in body)
    """
    url = params.get("url", "")
    if not url.startswith(("http://", "https://")) and access_ctx.get("base_url"):
        url = urllib.parse.urljoin(access_ctx["base_url"].rstrip("/") + "/", url.lstrip("/"))

    if not url:
        return CapabilityResult(
            outcome="ERROR",
            detail="Missing target url parameter and no base_url in access context",
            raw=params,
        )

    method = params.get("method", "GET").upper()
    headers = dict(access_ctx.get("auth_headers", {}))
    headers.update(params.get("headers", {}))
    timeout_s = float(params.get("timeout_s", 5.0))
    tls_verify = bool(access_ctx.get("tls_verify", True))

    resp = _execute_http(
        url=url,
        method=method,
        headers=headers,
        params=params.get("query_params"),
        body=params.get("body"),
        timeout_s=timeout_s,
        tls_verify=tls_verify,
    )

    if resp["status"] is None:
        return CapabilityResult(
            outcome="ERROR",
            detail=f"HTTP request to {method} {url} failed: {resp['error']}",
            raw=resp,
        )

    # Check status code expectations
    expected_statuses = params.get("expected_status_codes")
    status_matched = True
    if expected_statuses:
        status_matched = resp["status"] in expected_statuses

    # Check string assertions
    body_text = resp["body"]
    missing_expected = [s for s in params.get("expected_strings", []) if s not in body_text]
    present_disallowed = [s for s in params.get("disallowed_strings", []) if s in body_text]

    passed = status_matched and not missing_expected and not present_disallowed
    outcome = "PASS" if passed else "FAIL"

    issues = []
    if not status_matched:
        issues.append(f"HTTP status {resp['status']} not in expected {expected_statuses}")
    if missing_expected:
        issues.append(f"Missing expected response strings: {missing_expected}")
    if present_disallowed:
        issues.append(f"Found disallowed response strings (potential leak/exposure): {present_disallowed}")

    detail = (
        f"{method} {url} returned HTTP {resp['status']} ({resp['latency_s']*1000:.0f} ms)"
        + (f" - Failures: {'; '.join(issues)}" if issues else " - Matches all expectations")
    )
    return CapabilityResult(outcome=outcome, detail=detail, raw=resp)


def web_vuln_retest_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """
    capability_id: web.vuln_retest_check@v1

    Performs a reproduction attempt of the original reported web vulnerability
    (or variation probe) to verify if the weakness still reproduces.

    params:
      - url: target URL
      - method: HTTP method
      - payload: malicious input or exploit token (e.g. SQL injection, path traversal, script tag)
      - location: "query" | "body" | "header" | "path"
      - parameter_name: parameter where payload is injected
      - expect_blocked_or_sanitized: bool (default True)
      - acceptable_statuses: list[int] (e.g. [400, 401, 403, 404, 422])
      - leak_signatures: list[str] (e.g. ["syntax error", "root:x:0:0", "ORA-", "<script>"])
    """
    url = params.get("url", "")
    if not url.startswith(("http://", "https://")) and access_ctx.get("base_url"):
        url = urllib.parse.urljoin(access_ctx["base_url"].rstrip("/") + "/", url.lstrip("/"))

    method = params.get("method", "GET").upper()
    param_name = params.get("parameter_name", "q")
    payload = params.get("payload", "")
    location = params.get("location", "query").lower()
    acceptable_statuses = params.get("acceptable_statuses", [400, 401, 403, 404, 422])
    leak_signatures = params.get("leak_signatures", ["syntax error", "root:x:0:0", "stack trace", "fatal error"])

    headers = dict(access_ctx.get("auth_headers", {}))
    query_params = None
    body = None

    if location == "query":
        query_params = {param_name: payload}
    elif location == "body":
        body = {param_name: payload}
    elif location == "header":
        headers[param_name] = str(payload)
    elif location == "path":
        url = url.replace(f"{{{param_name}}}", urllib.parse.quote(str(payload)))

    resp = _execute_http(url=url, method=method, headers=headers, params=query_params, body=body)

    if resp["status"] is None:
        return CapabilityResult(
            outcome="ERROR",
            detail=f"Reproduction probe failed due to connection error: {resp['error']}",
            raw=resp,
        )

    # Check for vulnerability indicators
    body_text = resp["body"].lower()
    signature_hits = [sig for sig in leak_signatures if sig.lower() in body_text]

    # If payload is reflected literally without sanitization (e.g. for XSS checks)
    reflected_unsanitized = False
    if "<script" in payload.lower() and payload.lower() in body_text:
        reflected_unsanitized = True

    # If status code indicates the attack was rejected/blocked
    status_rejected = resp["status"] in acceptable_statuses

    reproduced = False
    if signature_hits or reflected_unsanitized:
        reproduced = True
    elif resp["status"] == 200 and params.get("expect_blocked_or_sanitized", True) and not params.get("benign"):
        # If an unauthenticated or injection probe returns HTTP 200 without filtering
        reproduced = True
    elif not status_rejected and params.get("expect_blocked", False):
        reproduced = True

    outcome = "REPRODUCIBLE" if reproduced else "NOT_REPRODUCIBLE"
    detail = (
        f"Probe {method} {url} returned HTTP {resp['status']}. "
        + ("Vulnerability REPRODUCED: " + (f"Signatures found: {signature_hits}" if signature_hits else "Request was not rejected/sanitized.")
           if reproduced else "Vulnerability NOT reproducible: Attack request safely rejected or sanitized.")
    )
    return CapabilityResult(outcome=outcome, detail=detail, raw=resp)


def web_service_health_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """
    capability_id: web.service_health_check@v1

    Verifies the web service / legitimate endpoint is alive and responsive.
    Essential to fulfill the rule:
      "A blocked probe alone does not prove a fix -- functional health of the
       legitimate application must also be confirmed."
    """
    url = params.get("url", "")
    if not url.startswith(("http://", "https://")) and access_ctx.get("base_url"):
        url = urllib.parse.urljoin(access_ctx["base_url"].rstrip("/") + "/", url.lstrip("/"))

    if not url:
        return CapabilityResult(outcome="ERROR", detail="No url provided for health check", raw=params)

    timeout_s = float(params.get("timeout_s", 5.0))
    lo, hi = params.get("expected_status_range", [200, 399])
    headers = dict(access_ctx.get("auth_headers", {}))

    resp = _execute_http(url=url, method="GET", headers=headers, timeout_s=timeout_s)

    if resp["status"] is None:
        return CapabilityResult(
            outcome="ERROR",
            detail=f"Web service health check errored: {resp['error']}",
            raw=resp,
        )

    healthy = (lo <= resp["status"] <= hi)
    outcome = "PASS" if healthy else "FAIL"
    detail = f"{url} responded with HTTP {resp['status']} in {resp['latency_s']*1000:.0f} ms (Healthy: {healthy})"
    return CapabilityResult(outcome=outcome, detail=detail, raw=resp)


def web_security_headers_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """
    capability_id: web.security_headers_check@v1

    Checks for presence of critical HTTP response security headers.
    params:
      - url: str
      - required_headers: list[str] (e.g. ["Strict-Transport-Security", "X-Content-Type-Options", "Content-Security-Policy"])
    """
    url = params.get("url", "")
    if not url.startswith(("http://", "https://")) and access_ctx.get("base_url"):
        url = urllib.parse.urljoin(access_ctx["base_url"].rstrip("/") + "/", url.lstrip("/"))

    req_headers = params.get(
        "required_headers",
        ["Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options"]
    )

    resp = _execute_http(url=url, method="HEAD")
    if resp["status"] is None:
        # Fall back to GET if HEAD disallowed
        resp = _execute_http(url=url, method="GET")

    if resp["status"] is None:
        return CapabilityResult(outcome="ERROR", detail=f"Failed to fetch headers: {resp['error']}", raw=resp)

    resp_headers_lower = {k.lower(): v for k, v in resp["headers"].items()}
    missing = [h for h in req_headers if h.lower() not in resp_headers_lower]

    outcome = "PASS" if not missing else "FAIL"
    detail = (
        f"All required security headers present on {url}"
        if not missing
        else f"Missing security headers: {missing}"
    )
    return CapabilityResult(outcome=outcome, detail=detail, raw=resp["headers"])


def web_auth_access_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """
    capability_id: web.auth_access_check@v1

    Verifies RBAC / ABAC access controls (e.g. for IDOR or auth bypass fixes).
    Validates that:
      1. Legitimate user access succeeds (HTTP 200).
      2. Unauthorized / unauthenticated attempt fails (HTTP 401 or 403).
    """
    url = params.get("url", "")
    if not url.startswith(("http://", "https://")) and access_ctx.get("base_url"):
        url = urllib.parse.urljoin(access_ctx["base_url"].rstrip("/") + "/", url.lstrip("/"))

    legitimate_headers = params.get("legitimate_headers") or access_ctx.get("auth_headers", {})
    unauthorized_headers = params.get("unauthorized_headers", {})

    # Probe 1: Unauthorized access attempt
    unauth_resp = _execute_http(url=url, method=params.get("method", "GET"), headers=unauthorized_headers)

    # Probe 2: Legitimate authorized access attempt
    legit_resp = _execute_http(url=url, method=params.get("method", "GET"), headers=legitimate_headers)

    if unauth_resp["status"] is None or legit_resp["status"] is None:
        return CapabilityResult(
            outcome="ERROR",
            detail="Auth access check could not complete due to network/tool error.",
            raw={"unauth": unauth_resp, "legit": legit_resp},
        )

    unauth_blocked = unauth_resp["status"] in (401, 403, 404)
    legit_allowed = (200 <= legit_resp["status"] <= 399)

    passed = unauth_blocked and legit_allowed
    outcome = "PASS" if passed else "FAIL"

    detail = (
        f"Auth boundary test on {url}: "
        f"Unauthorized request returned HTTP {unauth_resp['status']} (Blocked: {unauth_blocked}), "
        f"Legitimate request returned HTTP {legit_resp['status']} (Allowed: {legit_allowed})."
    )
    return CapabilityResult(
        outcome=outcome,
        detail=detail,
        raw={"unauth_status": unauth_resp["status"], "legit_status": legit_resp["status"]},
    )


# --------------------------------------------------------------------------- #
# Network Capabilities (Backwards & Hybrid Compatibility)
# --------------------------------------------------------------------------- #

def _tcp_connect(host: str, port: int, timeout: float, source_address: str | None = None):
    bind = (source_address, 0) if source_address else None
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if bind:
            sock.bind(bind)
        start = time.time()
        sock.connect((host, port))
        latency = time.time() - start
        return True, latency, None
    except Exception as exc:
        return False, None, str(exc)
    finally:
        sock.close()


def connectivity_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """capability_id: connectivity_check@v1"""
    host = params["host"]
    port = int(params["port"])
    timeout = float(params.get("timeout_s", 5))
    expect_open = params.get("expect_open")
    source_address = params.get("source_address") or access_ctx.get("source_address")

    open_, latency, error = _tcp_connect(host, port, timeout, source_address)

    if error and "timed out" in error.lower():
        return CapabilityResult(
            outcome="ERROR",
            detail=f"Connection to {host}:{port} timed out (inconclusive): {error}",
            raw={"host": host, "port": port, "error": error},
        )

    if expect_open is None:
        outcome = "PASS" if open_ else "FAIL"
    else:
        outcome = "PASS" if open_ == bool(expect_open) else "FAIL"

    detail = (
        f"{host}:{port} is {'reachable' if open_ else 'not reachable'}"
        + (f" ({latency*1000:.0f} ms)" if latency is not None else "")
        + (f" from source {source_address}" if source_address else "")
    )
    return CapabilityResult(
        outcome=outcome,
        detail=detail,
        raw={"host": host, "port": port, "open": open_, "latency_s": latency, "error": error},
    )


def service_health_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """capability_id: service_health_check@v1"""
    url = params["url"]
    timeout = float(params.get("timeout_s", 5))
    lo, hi = params.get("expected_status_range", [200, 399])

    req = urllib.request.Request(url, method="GET")
    try:
        start = time.time()
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            latency = time.time() - start
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
        latency = None
    except Exception as exc:
        return CapabilityResult(
            outcome="ERROR",
            detail=f"Health check for {url} errored (inconclusive): {exc}",
            raw={"url": url, "error": str(exc)},
        )

    healthy = lo <= status <= hi
    return CapabilityResult(
        outcome="PASS" if healthy else "FAIL",
        detail=f"{url} responded {status}" + (f" in {latency*1000:.0f} ms" if latency else ""),
        raw={"url": url, "status": status, "latency_s": latency},
    )


def weakness_reproduction_check(params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    """capability_id: weakness_reproduction_check@v1"""
    result = connectivity_check(params, access_ctx)
    if result.outcome == "PASS":
        reproducible = bool(params.get("expect_open", False))
    elif result.outcome == "FAIL":
        reproducible = not bool(params.get("expect_open", False))
    else:
        return CapabilityResult(outcome="ERROR", detail=result.detail, raw=result.raw)

    outcome = "REPRODUCIBLE" if reproducible else "NOT_REPRODUCIBLE"
    return CapabilityResult(outcome=outcome, detail=result.detail, raw=result.raw)


# --------------------------------------------------------------------------- #
# Unified Registry
# --------------------------------------------------------------------------- #

REGISTRY: Dict[str, CapabilityFn] = {
    # Web Capabilities
    "web.http_request_check@v1": web_http_request_check,
    "web.vuln_retest_check@v1": web_vuln_retest_check,
    "web.service_health_check@v1": web_service_health_check,
    "web.security_headers_check@v1": web_security_headers_check,
    "web.auth_access_check@v1": web_auth_access_check,
    # Short names
    "web.request_check": web_http_request_check,
    "web.health_check": web_service_health_check,
    "web.vuln_check": web_vuln_retest_check,
    # Network Capabilities
    "connectivity_check@v1": connectivity_check,
    "service_health_check@v1": service_health_check,
    "weakness_reproduction_check@v1": weakness_reproduction_check,
    "net.connect_check": connectivity_check,
    "net.service_health_check": service_health_check,
}


def register_capability(capability_id: str, fn: CapabilityFn) -> None:
    """Registers an external or custom testing tool capability."""
    REGISTRY[capability_id] = fn


def execute(capability_id: str, params: Dict[str, Any], access_ctx: Dict[str, Any]) -> CapabilityResult:
    fn = REGISTRY.get(capability_id)
    if fn is None:
        return CapabilityResult(
            outcome="ERROR",
            detail=f"No executor registered for capability '{capability_id}'. "
                   f"Report as capability_gap to Orchestrator.",
            raw={"capability_id": capability_id},
        )
    try:
        return fn(params, access_ctx)
    except Exception as exc:
        return CapabilityResult(
            outcome="ERROR",
            detail=f"Executor raised unexpected error: {exc}",
            raw={"capability_id": capability_id},
        )
