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


def _normalize_profile(profile: str | None) -> str:
    raw = str(profile or "web").strip().lower()
    mapping = {
        "web": "web",
        "web_app": "web",
        "webapp": "web",
        "network": "network",
        "net": "network",
        "full": "full",
        "systems": "full",
        "safe": "safe",
    }
    return mapping.get(raw, "web")


def _as_dict(value: Any) -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return dict(value) if isinstance(value, dict) else {}


def _extract_technologies(web_inventory: dict[str, Any] | None, state: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None]] = set()
    for app in (web_inventory or {}).get("applications") or []:
        if not isinstance(app, dict):
            continue
        for tech in app.get("technologies") or []:
            if not isinstance(tech, dict):
                continue
            name = str(tech.get("name") or "").strip()
            version = tech.get("version")
            if not name:
                continue
            key = (name.lower(), str(version) if version is not None else None)
            if key in seen:
                continue
            seen.add(key)
            records.append(tech)
        for field in ("server", "waf"):
            raw = app.get(field)
            if isinstance(raw, str) and raw.strip():
                key = (raw.strip().lower(), None)
                if key not in seen:
                    seen.add(key)
                    records.append({"name": raw.strip(), "version": None, "collection_method": field})
    for tech in state.get("technologies") or []:
        if isinstance(tech, dict):
            name = str(tech.get("name") or "").strip()
            version = tech.get("version")
            key = (name.lower(), str(version) if version is not None else None)
            if name and key not in seen:
                seen.add(key)
                records.append(tech)
    return records


def _extract_subdomains_and_dns(results: dict[str, Any]) -> dict[str, Any]:
    by_host: dict[str, dict[str, Any]] = {}

    def _touch(host: Any, source: str, ips: list[str] | None = None, origin_candidate: bool = False, cdn: str | None = None) -> None:
        h = str(host or "").strip().lower().rstrip(".")
        if not h:
            return
        entry = by_host.setdefault(
            h,
            {
                "hostname": h,
                "subdomain": h,
                "ips": [],
                "sources": [],
                "origin_candidate": False,
                "cdn": None,
            },
        )
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        for ip in ips or []:
            ip_s = str(ip).strip()
            if ip_s and ip_s not in entry["ips"]:
                entry["ips"].append(ip_s)
        if origin_candidate:
            entry["origin_candidate"] = True
        if cdn and not entry["cdn"]:
            entry["cdn"] = cdn

    passive_data = (results.get("passive_subdomains") or {}).get("data") or {}
    passive_sources = passive_data.get("subdomain_sources") or {}
    for item in passive_data.get("subdomains") or []:
        if isinstance(item, dict):
            h = item.get("subdomain") or item.get("hostname") or item.get("name")
            srcs = passive_sources.get(str(h), [])
            _touch(h, ",".join(srcs) if srcs else "passive_subdomains", item.get("ips") or [])
        else:
            srcs = passive_sources.get(str(item), [])
            _touch(item, ",".join(srcs) if srcs else "passive_subdomains")

    for rec in passive_data.get("host_ip_records") or []:
        if isinstance(rec, dict) and rec.get("host"):
            _touch(rec["host"], str(rec.get("source") or "passive_dns"), [str(rec["ip"])] if rec.get("ip") else [])

    for tool_name in ("subdomain_enum", "subdomain_permutations"):
        tdata = (results.get(tool_name) or {}).get("data") or {}
        for item in tdata.get("subdomains") or []:
            if isinstance(item, dict):
                _touch(item.get("subdomain") or item.get("hostname") or item.get("name"), tool_name, item.get("ips") or [])
            else:
                _touch(item, tool_name)

    amass_data = (results.get("amass_enum") or {}).get("data") or {}
    for name in amass_data.get("names") or []:
        _touch(name, "amass_enum")

    origin_data = (results.get("origin_discovery_scan") or {}).get("data") or {}
    for host in origin_data.get("ct_subdomains") or []:
        _touch(host, "ct_origin")
    origin_candidates = origin_data.get("origin_candidates") or []
    for cand in origin_candidates:
        if isinstance(cand, dict):
            c_ips = list(cand.get("ips") or ([cand["ip"]] if cand.get("ip") else []))
            _touch(
                cand.get("hostname") or cand.get("subdomain"),
                str(cand.get("source") or "origin_discovery"),
                c_ips,
                origin_candidate=bool(cand.get("possible_origin", True)),
                cdn=cand.get("cdn"),
            )

    dns_records: dict[str, list[Any]] = {}
    for dns_tool in ("dns_recon", "dns_nslookup"):
        recs = ((results.get(dns_tool) or {}).get("data") or {}).get("records") or {}
        if isinstance(recs, dict):
            for rtype, vals in recs.items():
                bucket = dns_records.setdefault(str(rtype), [])
                for v in vals or []:
                    if v not in bucket:
                        bucket.append(v)

    email_data = (results.get("email_auth") or {}).get("data") or {}
    if isinstance(email_data, dict):
        for k in ("spf", "dmarc", "mx"):
            if email_data.get(k):
                dns_records[k.upper()] = list(email_data[k]) if isinstance(email_data[k], list) else [email_data[k]]

    return {
        "subdomains": list(by_host.values()),
        "origin_candidates": origin_candidates,
        "front_end_cdn": list(origin_data.get("front_end_cdn") or []),
        "front_end_ips": list(origin_data.get("front_end_ips") or []),
        "dns_records": dns_records,
    }


def _normalize_services(result_contract: dict[str, Any], state: dict[str, Any]) -> list[dict[str, Any]]:
    raw_services = state.get("services") or ((result_contract.get("inventory") or {}).get("services") or [])
    normalized: list[dict[str, Any]] = []
    seen: set[tuple[Any, Any, str]] = set()
    for item in raw_services:
        svc = _as_dict(item)
        port = svc.get("port")
        transport = str(svc.get("transport") or "tcp").lower()
        name = str(svc.get("name") or svc.get("service") or "unknown").strip()
        svc["name"] = name
        svc.setdefault("service", name)
        key = (port, transport, name.lower())
        if key in seen:
            continue
        seen.add(key)
        normalized.append(svc)
    return normalized


def _extract_sitemap_and_endpoints(
    web_inventory: dict[str, Any] | None,
    results: dict[str, Any],
    historical_urls: list[Any],
) -> tuple[list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    wc_data = (results.get("web_content") or {}).get("data") or {}
    sitemap_urls: list[str] = []
    seen_sm: set[str] = set()
    for u in wc_data.get("sitemap_urls") or []:
        s = str(u or "").strip()
        if s and s not in seen_sm:
            seen_sm.add(s)
            sitemap_urls.append(s)
    hist_data = (results.get("historical_urls") or {}).get("data") or {}
    for u in hist_data.get("archived_sitemaps") or []:
        s = str(u or "").strip()
        if s and s not in seen_sm:
            seen_sm.add(s)
            sitemap_urls.append(s)
    sitemap_files = [f for f in (wc_data.get("sitemap_files") or []) if isinstance(f, dict)]

    endpoints: list[dict[str, Any]] = []
    seen_ep: set[tuple[str, str]] = set()
    from urllib.parse import urlparse

    def _add_ep(rec: dict[str, Any]) -> None:
        method = str(rec.get("method") or "GET").upper()
        url_or_path = str(rec.get("url") or rec.get("path") or rec.get("endpoint") or "").strip()
        if not url_or_path:
            return
        key = (method, url_or_path)
        if key in seen_ep:
            return
        seen_ep.add(key)
        endpoints.append({**rec, "method": method, "url": url_or_path, "path": rec.get("path") or url_or_path})

    for ep in (web_inventory or {}).get("endpoints") or []:
        if isinstance(ep, dict):
            _add_ep(ep)

    for sm_u in sitemap_urls:
        _add_ep({
            "method": "GET",
            "url": sm_u,
            "path": urlparse(sm_u).path or "/",
            "source": "sitemap",
            "parameters": [],
            "status_code": "sitemap",
        })

    for h in historical_urls or []:
        raw_u = str(h.get("url") if isinstance(h, dict) else h).strip()
        if not raw_u:
            continue
        params = sorted((h.get("parameter_values") or {}).keys()) if isinstance(h, dict) and isinstance(h.get("parameter_values"), dict) else []
        src = str(h.get("source") or "historical_urls") if isinstance(h, dict) else "historical_urls"
        _add_ep({
            "method": "GET",
            "url": raw_u,
            "path": urlparse(raw_u).path or "/",
            "source": src,
            "parameters": params,
            "status_code": h.get("status") if isinstance(h, dict) else None,
        })

    return sitemap_urls, sitemap_files, endpoints


def _build_tool_runs(results: dict[str, Any]) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    for name, payload in (results or {}).items():
        if not isinstance(payload, dict):
            continue
        ev_texts = []
        for ev in (payload.get("evidence") or [])[:8]:
            if isinstance(ev, dict):
                ev_texts.append(str(ev.get("summary") or ev.get("detail") or ev))
            else:
                ev_texts.append(str(ev))
        runs.append({
            "tool": name,
            "status": str(payload.get("status") or "ok"),
            "category": str(payload.get("category") or ""),
            "command": str(payload.get("command") or f"{name}"),
            "summary": str(payload.get("summary") or ""),
            "duration_ms": payload.get("duration_ms"),
            "error": payload.get("error"),
            "evidence": ev_texts,
        })
    return runs


def _build_detailed_payload(
    result: Any,
    state: dict[str, Any],
    *,
    extra_events: list[str] | None = None,
    extra_errors: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    contract_dict = result.model_dump(mode="json")
    web_inventory = result.web_inventory.model_dump(mode="json") if result.web_inventory else None
    artifacts = result.artifacts.model_dump(mode="json")
    results = dict(state.get("results") or {})
    extracted = _extract_subdomains_and_dns(results)
    historical_urls = list(artifacts.get("historical_urls") or [])
    if not historical_urls:
        historical_urls = list(((results.get("historical_urls") or {}).get("data") or {}).get("urls") or [])
    sitemap_urls, sitemap_files, merged_endpoints = _extract_sitemap_and_endpoints(web_inventory, results, historical_urls)
    if isinstance(web_inventory, dict):
        web_inventory["endpoints"] = merged_endpoints

    return contract_dict, {
        "events": list(state.get("events") or extra_events or []),
        "results": results,
        "tool_runs": _build_tool_runs(results),
        "executed": list(state.get("executed") or []),
        "services": _normalize_services(contract_dict, state),
        "technologies": _extract_technologies(web_inventory, state),
        "subdomains": extracted["subdomains"],
        "origin_candidates": extracted["origin_candidates"],
        "front_end_cdn": extracted["front_end_cdn"],
        "front_end_ips": extracted["front_end_ips"],
        "dns_records": extracted["dns_records"],
        "historical_urls": historical_urls,
        "sitemap_urls": sitemap_urls,
        "sitemap_files": sitemap_files,
        "endpoints": merged_endpoints,
        "findings": list(state.get("findings") or []),
        "inventory": dict(state.get("inventory") or contract_dict.get("inventory") or {}),
        "web_inventory": web_inventory,
        "artifacts": artifacts,
        "discovery_contract": contract_dict,
        "errors": list(dict.fromkeys(list(state.get("errors") or []) + list(extra_errors or []))),
        "coverage_gaps": list(state.get("coverage_gaps") or []),
    }


def _coerce_auth_config_and_headers(target: str, auth_config: dict[str, Any], runtime_headers: dict[str, str], AuthConfigCls: Any) -> tuple[Any, dict[str, str]]:
    cfg = dict(auth_config or {})
    cfg.setdefault("target", target)
    raw_type = str(cfg.get("auth_type") or "bearer").strip().lower()
    cfg["auth_type"] = raw_type if raw_type in {"cookie", "bearer", "header", "multiple"} else "header"
    cfg.setdefault("run_authenticated_rescan", True)
    cfg.setdefault("header_names", list((runtime_headers or {}).keys()) if cfg["auth_type"] != "cookie" else [])
    cfg.setdefault("cookie_names", ["session"] if cfg["auth_type"] == "cookie" else [])
    return AuthConfigCls.model_validate(cfg), dict(runtime_headers or {})


def _coerce_auth_sessions(target: str, sessions: list[dict[str, Any]], AuthSessionConfigCls: Any) -> list[tuple[Any, dict[str, str]]]:
    parsed: list[tuple[Any, dict[str, str]]] = []
    for idx, entry in enumerate(sessions or []):
        if not isinstance(entry, dict):
            continue
        if "config" in entry and "headers" in entry:
            cfg = dict(entry["config"] or {})
            cfg.setdefault("target", target)
            cfg.setdefault("run_authenticated_rescan", True)
            config = AuthSessionConfigCls.model_validate(cfg)
            headers = dict(entry.get("headers") or {})
            if not headers:
                raise ValueError("Each authenticated session requires runtime headers.")
            parsed.append((config, headers))
            continue

        secret_value = str(entry.get("secret_value") or entry.get("token") or "").strip()
        if not secret_value:
            continue
        label = str(entry.get("role_label") or entry.get("label") or f"role_{idx + 1}").strip()
        rank = int(entry.get("rank") or entry.get("privilege_rank") or (idx + 1))
        raw_type = str(entry.get("auth_type") or "bearer").strip().lower()
        auth_type = raw_type if raw_type in {"cookie", "bearer", "header", "multiple"} else "header"
        protected_route = str(entry.get("protected_route") or entry.get("protected_endpoint") or "").strip() or None
        header_name = str(entry.get("header_name") or ("Cookie" if auth_type == "cookie" else "Authorization")).strip()

        if auth_type == "cookie":
            if header_name.lower() == "cookie":
                headers = {"Cookie": secret_value}
                cname = secret_value.split("=", 1)[0].strip() if "=" in secret_value else "session"
                cookie_names = [cname or "session"]
            else:
                cookie_val = secret_value if "=" in secret_value else f"{header_name}={secret_value}"
                headers = {"Cookie": cookie_val}
                cookie_names = [header_name]
            header_names: list[str] = []
        elif auth_type == "bearer":
            hname = header_name or "Authorization"
            tok = secret_value if secret_value.lower().startswith("bearer ") else f"Bearer {secret_value}"
            headers = {hname: tok}
            header_names = [hname]
            cookie_names = []
        else:
            hname = header_name or "X-API-Key"
            headers = {hname: secret_value}
            header_names = [hname]
            cookie_names = []

        config = AuthSessionConfigCls.model_validate(
            {
                "target": target,
                "auth_type": auth_type,
                "protected_endpoint": protected_route,
                "header_names": header_names,
                "cookie_names": cookie_names,
                "run_authenticated_rescan": True,
                "label": label,
                "privilege_rank": rank,
            }
        )
        parsed.append((config, headers))
    return parsed


def run_discovery_for_platform_detailed(
    *, target: str, profile: str = "web", on_event: Callable[[str], None] | None = None,
    on_tool_result: Callable[[str, dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the contract plus sanitized UI-facing tool output for one run."""
    default_discovery_input, _ = _discovery_api()
    from app.agents.graph import run_discovery_with_state

    norm_profile = _normalize_profile(profile)
    discovery_input = default_discovery_input(target, consent=True, profile=norm_profile)
    result, state = run_discovery_with_state(
        discovery_input, profile=norm_profile, progress_callback=on_event,
        tool_result_callback=on_tool_result,
    )
    return _build_detailed_payload(result, state)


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

    norm_profile = _normalize_profile(profile)
    discovery_input = default_discovery_input(target, consent=True, profile=norm_profile)
    config, clean_headers = _coerce_auth_config_and_headers(target, auth_config, runtime_headers, AuthConfig)

    captured_state: dict[str, Any] = {}
    def _capturing_runner(*args: Any, **kwargs: Any):
        res, st = run_discovery_with_state(*args, **kwargs)
        merged_results = dict(captured_state.get("results") or {})
        merged_results.update(st.get("results") or {})
        captured_state.update(st)
        captured_state["results"] = merged_results
        return res, st

    _, result, validation = run_authenticated_discovery(
        discovery_input,
        profile=norm_profile,
        auth_config=config,
        runtime_headers=clean_headers,
        run_discovery_with_state=_capturing_runner,
        progress_callback=on_event,
        tool_result_callback=on_tool_result,
    )
    return _build_detailed_payload(
        result,
        captured_state,
        extra_events=["Unauthenticated baseline completed before authenticated validation."],
        extra_errors=[] if validation.validated else validation.notes,
    )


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

    norm_profile = _normalize_profile(profile)
    parsed = _coerce_auth_sessions(target, sessions, AuthSessionConfig)
    if not parsed:
        return run_discovery_for_platform_detailed(
            target=target, profile=norm_profile, on_event=on_event, on_tool_result=on_tool_result
        )

    captured_state: dict[str, Any] = {}
    def _capturing_runner(*args: Any, **kwargs: Any):
        res, st = run_discovery_with_state(*args, **kwargs)
        merged_results = dict(captured_state.get("results") or {})
        merged_results.update(st.get("results") or {})
        captured_state.update(st)
        captured_state["results"] = merged_results
        return res, st

    discovery_input = default_discovery_input(target, consent=True, profile=norm_profile)
    _, result, validations = run_multi_role_authenticated_discovery(
        discovery_input,
        profile=norm_profile,
        sessions=parsed,
        run_discovery_with_state=_capturing_runner,
        progress_callback=on_event,
        tool_result_callback=on_tool_result,
    )
    extra_errors = [note for record in validations if not record.validated for note in record.notes]
    return _build_detailed_payload(
        result,
        captured_state,
        extra_events=["Unauthenticated baseline and multi-role sessions completed."],
        extra_errors=extra_errors,
    )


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
