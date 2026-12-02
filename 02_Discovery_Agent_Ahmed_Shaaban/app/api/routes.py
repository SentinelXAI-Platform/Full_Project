"""HTTP routes for the assessment interface and JSON API."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from app.agents.graph import run_assessment, run_discovery
from app.config import ROOT, settings
from app.contracts import DiscoveryInput, SCHEMA_MODELS, default_discovery_input
from app.llm import provider as llm_provider
from app.reporting import build_json_report, build_report
from app.tools.registry import all_specs, specs_for_profile

router = APIRouter()
_TEMPLATES_DIR = ROOT / "app" / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR)) if _TEMPLATES_DIR.is_dir() else None


def _render_fallback_html(result: dict | None, target: str = "") -> HTMLResponse:
    """Minimal fallback HTML when standalone module UI templates are consolidated."""
    summary = (result or {}).get("summary", {}) if isinstance(result, dict) else {}
    return HTMLResponse(
        f"""<!doctype html><html><head><title>Discovery Service API</title></head>
<body>
<h1>SentinelX Discovery Agent Service</h1>
<p>Target: {target or 'none'}</p>
<section><h2>ROUTE COVERAGE</h2><pre>{summary.get('routes_observed', 0)} observed</pre></section>
<section><h2>AUTHENTICATION COVERAGE</h2><pre>Auth profile verified</pre></section>
<form method="post" action="/report.json"><button type="submit">Download JSON report</button></form>
</body></html>"""
    )

_PROFILES = ["safe", "web", "network", "full"]
_SCAN_CACHE: dict[str, dict] = {}


def _store_scan(result: dict) -> dict:
    scan_id = str(result.get("scan_id") or "")
    if scan_id:
        _SCAN_CACHE[scan_id] = result
    return result


def _assessment_for_download(scan_id: str, target: str, consent: bool, profile: str) -> dict:
    """Reuse a displayed scan when possible; preserve fresh-scan fallback."""
    return _SCAN_CACHE.get(scan_id) or _store_scan(
        run_assessment(target=target, consent=consent, profile=profile)
    )


@router.get("/healthz")
def healthz() -> dict:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.version,
        "llm": settings.llm_enabled,
    }


@router.get("/api/llm")
def llm_status() -> dict:
    """Whether LLM reasoning is active (never exposes the API key)."""
    return llm_provider.describe()


@router.get("/api/tools")
def list_tools() -> dict:
    return {
        "tools": [
            {
                "name": spec.name,
                "description": spec.description,
                "category": spec.category,
                "effect_class": spec.effect_class,
                "capability": spec.capability,
                "priority": spec.priority,
                "version": spec.version,
                "profiles": list(spec.profiles),
                "requires": list(spec.requires),
            }
            for spec in all_specs()
        ]
    }


@router.get("/api/contracts")
def contracts() -> dict:
    """The SentinelX shared-agent JSON Schemas (Discovery role)."""
    return {name: model.model_json_schema() for name, model in SCHEMA_MODELS.items()}


@router.post("/api/discovery")
def api_discovery(inp: DiscoveryInput) -> JSONResponse:
    """Run Discovery against a validated contract input and return the contract result."""
    result = run_discovery(inp)
    return JSONResponse(result.model_dump(mode="json"))


@router.get("/", response_class=HTMLResponse)
def home(request: Request):
    if templates is None or not (_TEMPLATES_DIR / "index.html").is_file():
        return _render_fallback_html(None)
    return templates.TemplateResponse(
        request,
        "index.html",
        {"result": None, "profiles": _PROFILES, "tool_count": len(all_specs())},
    )


@router.post("/scan", response_class=HTMLResponse)
def scan(
    request: Request,
    target: str = Form(""),
    consent: bool = Form(False),
    profile: str = Form("safe"),
):
    result = _store_scan(run_assessment(target=target, consent=consent, profile=profile))
    if templates is None or not (_TEMPLATES_DIR / "index.html").is_file():
        return _render_fallback_html(result, target=target)
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "result": result,
            "target": target,
            "profile": profile,
            "profiles": _PROFILES,
            "tool_count": len(all_specs()),
            "generated": datetime.now().isoformat(timespec="seconds"),
        },
    )


@router.post("/api/scan")
def api_scan(
    target: str = Form(""),
    consent: bool = Form(False),
    profile: str = Form("safe"),
) -> JSONResponse:
    result = _store_scan(run_assessment(target=target, consent=consent, profile=profile))
    return JSONResponse(result)


@router.post("/report.json")
def report_json(
    target: str = Form(""),
    consent: bool = Form(True),
    profile: str = Form("safe"),
    scan_id: str = Form(""),
) -> JSONResponse:
    """Download the assessment as a machine-readable JSON report."""
    result = _assessment_for_download(scan_id, target, consent, profile)
    filename = f"pentest-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    return JSONResponse(
        build_json_report(result),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/discovery.json")
def discovery_json(
    target: str = Form(""),
    consent: bool = Form(True),
    profile: str = Form("safe"),
    scan_id: str = Form(""),
) -> JSONResponse:
    """Download only the strict DiscoveryResult contract for downstream agents."""
    cached = _SCAN_CACHE.get(scan_id)
    if cached and cached.get("agent_result"):
        payload = cached["agent_result"]
    else:
        inp = default_discovery_input(target, consent=consent, profile=profile)
        payload = run_discovery(inp, profile=profile).model_dump(mode="json")
    filename = f"discovery-contract-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    return JSONResponse(
        payload,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/report")
def report(
    target: str = Form(""),
    consent: bool = Form(True),
    profile: str = Form("safe"),
    scan_id: str = Form(""),
):
    result = _assessment_for_download(scan_id, target, consent, profile)
    path: Path = build_report(result)
    return FileResponse(path, media_type="application/pdf", filename=path.name)
