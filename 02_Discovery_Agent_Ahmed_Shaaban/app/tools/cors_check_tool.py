"""Single-origin CORS observation; never attempts cross-origin data access."""
from __future__ import annotations
from app.net.http import request_with_retries
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.registry import tool
PROBE_ORIGIN = "https://sentinelx-cors-probe.invalid"
@tool(name="cors_check", description="Observe CORS response headers for one impossible Origin.", category="WEB", effect_class=EffectClass.READ_ONLY, capability="cors_check", requires=("base_url",), profiles=("web", "full"), order=92)
def cors_check(ctx: ToolContext) -> ToolResult:
    """Does not read cross-origin data or exploit any observed CORS behavior."""
    response = request_with_retries(ctx.target.base_url, method="GET", headers={"Origin": PROBE_ORIGIN}, retries=0, follow_redirects=False)
    if response.status_code is None: return ToolResult(tool="cors_check", status="failed", summary="CORS probe did not complete.", error=response.error, data={"classification": "unassessed"}, command="GET base origin with crafted Origin")
    acao = response.headers.get("access-control-allow-origin"); credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"
    classification = "reflects_arbitrary_origin_with_credentials" if acao == PROBE_ORIGIN and credentials else "reflects_arbitrary_origin" if acao == PROBE_ORIGIN else "wildcard" if acao == "*" else "restrictive" if acao else "not_cors_enabled"
    return ToolResult(tool="cors_check", status="ok", summary=f"CORS classification: {classification}.", data={"url": ctx.target.base_url, "classification": classification, "allow_origin": acao, "allow_credentials": credentials, "http_status": response.status_code}, evidence=[evidence("cors_check", f"ACAO={acao!r}; credentials={credentials}")], command="GET base origin with crafted Origin", note="Observed header behavior only; exploitability and impact were not assessed.")
