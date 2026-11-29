"""
In-process bridge from Orchestrator to the comprehensive 02_Discovery_Agent engine.
Runs all 50 discovery tools, passive/active enumeration, Cloudflare origin unmasking,
DNS/Subdomains/Takeover, Deep Crawl, and Multi-Role Authenticated Discovery.
"""

from __future__ import annotations

import sys
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

_PARENT_DIR = Path(__file__).resolve().parents[3]
DISCOVERY_PROJECT = _PARENT_DIR / "02_Discovery_Agent_Ahmed_Shaaban"


def _setup_discovery_namespace():
    """Ensure 02_Discovery_Agent packages and namespaces are importable alongside orchestrator."""
    if not DISCOVERY_PROJECT.is_dir():
        raise RuntimeError(f"Discovery Agent project was not found at {DISCOVERY_PROJECT}.")
    
    project_path = str(DISCOVERY_PROJECT)
    if project_path not in sys.path:
        sys.path.insert(0, project_path)

    import app
    disc_app_path = str(DISCOVERY_PROJECT / "app")
    if hasattr(app, "__path__") and disc_app_path not in app.__path__:
        try:
            app.__path__.append(disc_app_path)
        except Exception:
            pass

    try:
        import app.agents
        disc_agents_path = str(DISCOVERY_PROJECT / "app" / "agents")
        if hasattr(app.agents, "__path__") and disc_agents_path not in app.agents.__path__:
            app.agents.__path__.append(disc_agents_path)
    except Exception:
        pass


@lru_cache(maxsize=1)
def _discovery_api() -> tuple[Any, Any]:
    """Load Discovery lazily."""
    _setup_discovery_namespace()
    try:
        from app.agents.graph import run_discovery
        from app.contracts import default_discovery_input
    except ImportError as exc:
        raise RuntimeError(
            f"Discovery Agent dependencies could not be imported: {exc}"
        ) from exc
    return default_discovery_input, run_discovery


def run_discovery_for_platform_detailed(
    *, target: str, profile: str = "web", on_event: Callable[[str], None] | None = None,
    on_tool_result: Callable[[str, dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the contract plus sanitized UI-facing tool output for one run."""
    default_discovery_input, _ = _discovery_api()
    from app.agents.graph import run_discovery_with_state

    discovery_input = default_discovery_input(target, consent=True, profile=profile)
    result, state = run_discovery_with_state(
        discovery_input, profile=profile, progress_callback=on_event,
        tool_result_callback=on_tool_result,
    )
    return result.model_dump(mode="json"), {
        "events": state.get("events", []),
        "results": state.get("results", {}),
        "services": state.get("services", []),
        "findings": state.get("findings", []),
        "inventory": state.get("inventory", {}),
        "web_inventory": result.web_inventory.model_dump(mode="json") if result.web_inventory else None,
        "artifacts": result.artifacts.model_dump(mode="json"),
        "errors": state.get("errors", []),
        "coverage_gaps": state.get("coverage_gaps", []),
    }


def run_authenticated_discovery_for_platform_detailed(
    *, target: str, profile: str = "web", auth_config: dict[str, Any], runtime_headers: dict[str, str],
    on_event: Callable[[str], None] | None = None,
    on_tool_result: Callable[[str, dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run unauthenticated baseline followed by validated authenticated session scan."""
    default_discovery_input, _ = _discovery_api()
    from app.agents.authenticated import run_authenticated_discovery
    from app.agents.graph import run_discovery_with_state
    from app.contracts.discovery import AuthConfig

    discovery_input = default_discovery_input(target, consent=True, profile=profile)
    config = AuthConfig.model_validate(auth_config)
    _, result, validation = run_authenticated_discovery(
        discovery_input,
        profile=profile,
        auth_config=config,
        runtime_headers=runtime_headers,
        run_discovery_with_state=run_discovery_with_state,
        progress_callback=on_event,
        tool_result_callback=on_tool_result,
    )
    return result.model_dump(mode="json"), {
        "events": ["Unauthenticated baseline completed before authenticated validation."],
        "results": {},
        "services": [s.model_dump(mode="json") for a in result.inventory.assets for s in a.services],
        "findings": [],
        "inventory": result.inventory.model_dump(mode="json"),
        "web_inventory": result.web_inventory.model_dump(mode="json") if result.web_inventory else None,
        "artifacts": result.artifacts.model_dump(mode="json"),
        "errors": [] if validation.validated else validation.notes,
        "coverage_gaps": [],
    }


def run_multi_role_authenticated_discovery_for_platform_detailed(
    *, target: str, profile: str = "web", sessions: list[dict[str, Any]],
    on_event: Callable[[str], None] | None = None,
    on_tool_result: Callable[[str, dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run baseline followed by multi-role authenticated comparison for cross-role authorization matrix."""
    default_discovery_input, _ = _discovery_api()
    from app.agents.authenticated import run_multi_role_authenticated_discovery
    from app.agents.graph import run_discovery_with_state
    from app.contracts.discovery import AuthSessionConfig

    parsed: list[tuple[Any, dict[str, str]]] = []
    for entry in sessions:
        config = AuthSessionConfig.model_validate(entry["config"])
        headers = entry.get("headers")
        if not isinstance(headers, dict) or not headers:
            raise ValueError("Each authenticated session requires runtime headers.")
        parsed.append((config, headers))

    discovery_input = default_discovery_input(target, consent=True, profile=profile)
    _, result, validations = run_multi_role_authenticated_discovery(
        discovery_input,
        profile=profile,
        sessions=parsed,
        run_discovery_with_state=run_discovery_with_state,
        progress_callback=on_event,
        tool_result_callback=on_tool_result,
    )
    return result.model_dump(mode="json"), {
        "events": ["Unauthenticated baseline and multi-role sessions completed."],
        "results": {},
        "services": [s.model_dump(mode="json") for a in result.inventory.assets for s in a.services],
        "findings": [],
        "inventory": result.inventory.model_dump(mode="json"),
        "web_inventory": result.web_inventory.model_dump(mode="json") if result.web_inventory else None,
        "artifacts": result.artifacts.model_dump(mode="json"),
        "errors": [note for record in validations if not record.validated for note in record.notes],
        "coverage_gaps": [],
    }


def validate_discovery_auth_session(
    *, target: str, auth_config: Any, runtime_headers: dict[str, str], run_id: str,
) -> dict[str, Any]:
    """Validate a UI session without persisting raw headers."""
    if not isinstance(runtime_headers, dict) or not runtime_headers:
        raise ValueError("Authentication headers required for session validation.")
    if not isinstance(auth_config, dict):
        raise ValueError("Authentication configuration required.")
    default_discovery_input, _ = _discovery_api()
    from app.agents.authenticated import validate_session
    from app.contracts.discovery import AuthConfig

    config = AuthConfig.model_validate(auth_config)
    record = validate_session(
        scan_id=f"{run_id}:session-check",
        target=target,
        config=config,
        headers=runtime_headers,
    )
    return record.model_dump(mode="json")
