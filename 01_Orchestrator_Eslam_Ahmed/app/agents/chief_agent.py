import asyncio
import json
import logging
from datetime import datetime
from typing import TypedDict, List, Dict, Any, Optional
from langgraph.graph import StateGraph, END
from langchain_openai import ChatOpenAI
from app.core.config import settings
from app.api.websocket import manager

logger = logging.getLogger("sentinelx.chief_agent")


class SecurityState(TypedDict):
    """Main state object for the LangGraph workflow containing all agent data per MVb specification."""
    # Common fields
    workspace_id: str
    run_id: str
    task_id: str
    environment_id: str
    environment_kind: str  # REAL, TWIN, or BOTH
    objective: str
    selected_stages: List[str]
    scope_ref: str
    context_refs: List[str]
    evidence_refs: List[str]
    available_capabilities: Dict[str, Any]
    remaining_budget: Dict[str, Any]

    # Orchestrator-specific
    run_request: Dict[str, Any]
    target_refs: List[str]
    workflow_state: Dict[str, Any]
    agent_result_refs: Dict[str, Any]
    prerequisite_state: Dict[str, Any]
    pending_decisions: List[str]

    # Discovery-specific
    target_seeds: List[str]
    discovery_limits: Dict[str, Any]
    known_inventory_refs: List[str]
    access_profiles: List[Dict[str, Any]]
    network_context: Dict[str, Any]
    discovery_questions: List[str]

    # Pentesting-specific
    asset_inventory_ref: str
    graph_context_ref: str
    research_records: List[Dict[str, Any]]
    expected_behavior: Dict[str, Any]
    previous_test_refs: List[str]
    validation_limits: Dict[str, Any]

    # Patch-specific
    confirmed_finding_ref: str
    root_cause_context: Dict[str, Any]
    current_state_ref: str
    required_functionality: Dict[str, Any]
    repair_options: List[Dict[str, Any]]
    management_capabilities: Dict[str, Any]
    verification_environment: str
    recovery_context: Dict[str, Any]

    # Retest-specific
    original_finding_ref: str
    change_ref: str
    current_target_state_ref: str
    independent_expectations: Dict[str, Any]
    related_variations: List[str]
    access_and_health_context: Dict[str, Any]
    verification_purpose: str

    # Reporting-specific
    run_summary_ref: str
    inventory_and_graph_refs: List[str]
    finding_refs: List[str]
    coverage_records: Dict[str, Any]
    remediation_history_refs: List[str]
    event_refs: List[str]
    report_requirements: Dict[str, Any]
    approved_memory_refs: List[str]

    # Common output fields
    status: str  # DONE, MORE_WORK, BLOCKED, NEEDS_REVIEW, FAILED
    artifact_refs: List[str]
    evidence_refs_updated: List[str]
    proposed_actions: List[Dict[str, Any]]
    assumptions: List[str]
    coverage_gaps: List[str]
    required_gate: Optional[str]
    concise_rationale: Optional[str]
    next_objective: Optional[str]

    # Agent-specific outputs
    plan_version: Optional[str]
    tasks: List[Dict[str, Any]]
    dependencies: List[Dict[str, Any]]
    priorities: List[str]
    next_task: Optional[Dict[str, Any]]
    plan_changes: List[Dict[str, Any]]
    stop_or_wait_reason: Optional[str]

    assets: List[Dict[str, Any]]
    services: List[Dict[str, Any]]
    host_observations: List[Dict[str, Any]]
    relationship_proposals: List[Dict[str, Any]]
    observation_provenance: List[Dict[str, Any]]
    uncertainties: List[str]
    unassessed_targets: List[str]

    hypotheses: List[Dict[str, Any]]
    applicability_assessment: List[Dict[str, Any]]
    test_plan: Dict[str, Any]
    finding_proposals: List[Dict[str, Any]]
    impact_assessment: Dict[str, Any]
    follow_up_requests: List[str]
    capability_gaps: List[str]
    cleanup_obligations: List[str]

    proposal_id: Optional[str]
    proposal_version: Optional[str]
    base_state_digest: Optional[str]
    exact_change_ref: Optional[str]
    repair_rationale: Optional[str]
    alternatives_and_limits: Optional[str]
    verification_plan: Dict[str, Any]
    application_plan: Dict[str, Any]
    rollback_plan: Dict[str, Any]
    verification_result_refs: List[str]

    verification_plan_result: Dict[str, Any]
    security_check_results: List[Dict[str, Any]]
    variation_check_results: List[Dict[str, Any]]
    functional_check_results: List[Dict[str, Any]]
    control_and_health_results: List[Dict[str, Any]]
    tested_state_ref: Optional[str]
    verdict: Optional[str]
    closure_recommendation: Optional[str]

    report_snapshot: Optional[str]
    findings_summary: Dict[str, Any]
    evidence_links: List[Dict[str, Any]]
    coverage_summary: Dict[str, Any]
    remediation_summary: Dict[str, Any]
    execution_timeline: List[Dict[str, Any]]
    memory_proposals: List[Dict[str, Any]]
    review_requirements: List[str]

    # Legacy compatibility
    target: str
    domain: str
    auto_fix: bool
    findings: List[Dict[str, Any]]
    current_agent: str
    agent_results: Dict[str, Any]
    execution_log: List[str]
    assessment_id: str


class ChiefSecurityAgent:
    """
    Chief Security Agent - The Orchestrator (MVb Agent 01)
    Coordinates roles, prepares handoffs and revises the plan.
    """

    def __init__(self):
        self.agent_id = "orchestrator_agent"
        self.name = "Orchestrator 🧠"
        self.llm = None
        if settings.OPENAI_API_KEY and settings.OPENAI_API_KEY.strip():
            try:
                self.llm = ChatOpenAI(
                    model=getattr(settings, "OPENAI_MODEL", "qwen2.5-coder-3b-instruct"),
                    base_url=getattr(settings, "OPENAI_API_BASE", "http://localhost:1235/v1"),
                    api_key=settings.OPENAI_API_KEY,
                    temperature=0.3
                )
                logger.info(f"ChiefSecurityAgent initialized with Local LLM: {getattr(settings, 'OPENAI_MODEL', 'qwen2.5-coder-3b-instruct')} via {getattr(settings, 'OPENAI_API_BASE', 'http://localhost:1235/v1')}")
            except Exception as e:
                logger.warning(f"Failed to initialize OpenAI LLM: {e}")
        self.workflow = self._build_workflow()
        self.app = self.workflow.compile()

    def _build_workflow(self) -> StateGraph:
        """Build the 6-agent MVP workflow per MVb specification."""
        workflow = StateGraph(SecurityState)

        # Add 6 agent nodes per MVb
        workflow.add_node("orchestrator", self._orchestrator_node)
        workflow.add_node("discovery", self._discovery_node)
        workflow.add_node("pentesting", self._pentesting_node)
        workflow.add_node("patch", self._patch_node)
        workflow.add_node("retest", self._retest_node)
        workflow.add_node("reporting", self._reporting_node)

        # Define the workflow sequence per MVb handoff rules
        workflow.set_entry_point("orchestrator")

        # Orchestrator -> Discovery
        workflow.add_edge("orchestrator", "discovery")

        # Discovery -> Pentesting (accepted AssetInventory becomes asset_inventory_ref)
        workflow.add_edge("discovery", "pentesting")

        # Pentesting -> Patch (confirmed finding becomes confirmed_finding_ref)
        workflow.add_edge("pentesting", "patch")

        # Patch -> Retest (exact proposal becomes change_ref)
        workflow.add_edge("patch", "retest")

        # Retest -> Reporting (all roles -> Reporting)
        workflow.add_edge("retest", "reporting")

        # Reporting -> END
        workflow.add_edge("reporting", END)

        return workflow

    async def _orchestrator_node(self, state: SecurityState) -> SecurityState:
        """
        Orchestrator Agent (Agent 01)
        Coordinate roles, prepare handoffs and revise the plan.
        """
        await manager.broadcast(f"[ORCHESTRATOR 🧠] Coordinating assessment for target: {state['target']}")
        await manager.broadcast(f"[ORCHESTRATOR 🧠] Environment: {state['environment_kind']} | Objective: {state['objective']}")
        await manager.broadcast(f"[ORCHESTRATOR 🧠] Selected stages: {', '.join(state['selected_stages'])}")

        state["current_agent"] = "orchestrator"
        state["status"] = "MORE_WORK"

        # Generate run plan
        state["plan_version"] = "v1.0"
        state["tasks"] = [
            {
                "objective": "Discover assets and services",
                "responsible_agent": "discovery",
                "environment": state["environment_kind"],
                "stage": "discovery"
            },
            {
                "objective": "Test for vulnerabilities",
                "responsible_agent": "pentesting",
                "environment": state["environment_kind"],
                "stage": "pentesting"
            },
            {
                "objective": "Prepare patch proposals",
                "responsible_agent": "patch",
                "environment": state["environment_kind"],
                "stage": "patch"
            },
            {
                "objective": "Verify fixes",
                "responsible_agent": "retest",
                "environment": state["environment_kind"],
                "stage": "retest"
            },
            {
                "objective": "Generate report",
                "responsible_agent": "reporting",
                "environment": state["environment_kind"],
                "stage": "reporting"
            }
        ]
        state["next_task"] = state["tasks"][0]

        current_log = state.get("execution_log", [])
        state["execution_log"] = current_log + [f"Orchestrator: Plan generated with {len(state['tasks'])} tasks"]
        state["agent_results"]["orchestrator"] = {"status": "completed", "plan_version": state["plan_version"]}

        await manager.broadcast(f"[ORCHESTRATOR 🧠] Plan generated - Next task: Discovery")

        return state

    async def _discovery_node(self, state: SecurityState) -> SecurityState:
        """
        Discovery Agent (Agent 02)
        Build a sourced inventory of assets, services and available context.
        """
        from app.agents.discovery_agent import DiscoveryAgent

        await manager.broadcast(f"[DISCOVERY 🔍] Building asset inventory for target: {state['target']}")
        state["current_agent"] = "discovery"

        try:
            from app.agents.discovery_agent import DiscoveryAgent
            from app.agents.registry import ACTIVE_ASSESSMENT, AGENTS_REGISTRY
            from app.schemas.assessment import AgentStatus
            import threading

            discovery = DiscoveryAgent()
            profile = state.get("run_request", {}).get("discovery_profile", "web")
            auth_sessions = state.get("run_request", {}).get("auth_sessions")
            auth_config = state.get("run_request", {}).get("auth_config")
            runtime_headers = state.get("run_request", {}).get("runtime_headers")

            live_lock = threading.Lock()
            live_tool_runs: dict[str, dict] = {}
            live_endpoints: list[dict] = []
            seen_live_eps: set[tuple[str, str]] = set()
            live_sitemaps: list[str] = []
            seen_live_sitemaps: set[str] = set()
            live_sitemap_files: list[dict] = []
            live_subdomains: list[dict] = []
            seen_live_subs: set[str] = set()
            live_services: list[dict] = []
            seen_live_ports: set[tuple[Any, Any]] = set()

            if "discovery" in AGENTS_REGISTRY:
                AGENTS_REGISTRY["discovery"].status = AgentStatus.RUNNING
                AGENTS_REGISTRY["discovery"].progress = 5

            def _sync_tool_runs_locked() -> None:
                ACTIVE_ASSESSMENT["tool_runs"] = list(live_tool_runs.values())

            def _add_live_ep_locked(ep: dict) -> None:
                m = str(ep.get("method") or "GET").upper()
                u = str(ep.get("url") or ep.get("path") or "").strip()
                if not u or (m, u) in seen_live_eps:
                    return
                seen_live_eps.add((m, u))
                live_endpoints.append({**ep, "method": m, "url": u, "path": ep.get("path") or u})

            # Real-time event forwarder to UI websocket + running-tool tracker
            def on_discovery_event(event_text: str):
                raw = str(event_text or "")
                if raw.startswith("[TOOL_START] "):
                    rest = raw[len("[TOOL_START] "):]
                    parts = [p.strip() for p in rest.split("|")]
                    tname = parts[0] if parts else "tool"
                    cat = next((p[9:].strip() for p in parts if p.startswith("category=")), "DISCOVERY")
                    desc = parts[-1] if len(parts) > 2 else ""
                    with live_lock:
                        entry = {
                            "tool": tname,
                            "status": "running",
                            "category": cat,
                            "command": desc or f"Starting {tname}...",
                            "summary": desc or "Executing...",
                            "duration_ms": None,
                            "evidence": [],
                        }
                        live_tool_runs[tname] = entry
                        _sync_tool_runs_locked()
                        if "discovery" in AGENTS_REGISTRY:
                            AGENTS_REGISTRY["discovery"].last_action = f"Running {tname}"
                    manager.broadcast_sync(f"[TOOL_EVENT] {json.dumps(entry)}")
                    manager.broadcast_sync(f"[DISCOVERY 🔍] ▶ START {tname} ({cat})")
                    return
                if raw.startswith("[TOOL_DONE] "):
                    # Detailed structured payload arrives via on_discovery_tool_result
                    return
                manager.broadcast_sync(f"[DISCOVERY 🔍] {raw}")

            def on_discovery_tool_result(tool_name: str, payload: dict):
                if not isinstance(payload, dict):
                    return
                data = payload.get("data") or {}
                ev_texts = []
                for ev in (payload.get("evidence") or [])[:8]:
                    if isinstance(ev, dict):
                        ev_texts.append(str(ev.get("summary") or ev.get("detail") or ev))
                    else:
                        ev_texts.append(str(ev))
                entry = {
                    "tool": tool_name,
                    "status": str(payload.get("status") or "ok"),
                    "category": str(payload.get("category") or ""),
                    "command": str(payload.get("command") or tool_name),
                    "summary": str(payload.get("summary") or ""),
                    "duration_ms": payload.get("duration_ms"),
                    "error": payload.get("error"),
                    "evidence": ev_texts,
                }
                with live_lock:
                    live_tool_runs[tool_name] = entry
                    _sync_tool_runs_locked()

                    # Incremental live population of Endpoints, Site Map, Subdomains, Ports
                    for sm_u in (data.get("sitemap_urls") or []):
                        su = str(sm_u or "").strip()
                        if su and su not in seen_live_sitemaps:
                            seen_live_sitemaps.add(su)
                            live_sitemaps.append(su)
                        _add_live_ep_locked({"method": "GET", "url": su, "source": "sitemap", "parameters": [], "status_code": "sitemap"})
                    for sm_f in (data.get("sitemap_files") or []):
                        if isinstance(sm_f, dict) and sm_f not in live_sitemap_files:
                            live_sitemap_files.append(sm_f)
                    if tool_name == "web_content":
                        for p, fentry in (data.get("found") or {}).items():
                            if isinstance(fentry, dict):
                                _add_live_ep_locked({"method": "GET", "url": fentry.get("url") or p, "source": "web_content", "status_code": fentry.get("status")})
                                for u in (fentry.get("urls") or []):
                                    _add_live_ep_locked({"method": "GET", "url": str(u), "source": "web_content:sitemap", "status_code": "sitemap"})
                                for d in (fentry.get("disallow") or []) + (fentry.get("allow") or []):
                                    _add_live_ep_locked({"method": "GET", "url": str(d), "source": "web_content:robots"})
                    for page in (data.get("pages") or []):
                        if isinstance(page, dict):
                            _add_live_ep_locked({"method": "GET", "url": page.get("url") or page.get("path"), "source": tool_name, "status_code": page.get("status")})
                    for p_u in (data.get("parameterized_urls") or []):
                        _add_live_ep_locked({"method": "GET", "url": str(p_u), "source": f"{tool_name}:param"})
                    for r in (data.get("spa_routes") or []) + (data.get("paths") or []):
                        if isinstance(r, dict):
                            _add_live_ep_locked({"method": "GET", "url": r.get("path") or r.get("url"), "source": tool_name, "status_code": r.get("status")})
                        elif isinstance(r, str):
                            _add_live_ep_locked({"method": "GET", "url": r, "source": tool_name, "parameters": data.get("parameters") or []})
                    for call in (data.get("calls") or []):
                        if isinstance(call, dict):
                            _add_live_ep_locked({"method": call.get("method") or "GET", "url": call.get("path"), "source": tool_name, "parameters": (call.get("body_shape") or {}).get("fields") or []})
                    for surf in (data.get("surfaces") or []):
                        if isinstance(surf, dict):
                            for op in (surf.get("operations") or []):
                                if isinstance(op, dict):
                                    _add_live_ep_locked({"method": op.get("method") or "GET", "url": op.get("path"), "source": "openapi", "parameters": op.get("parameters") or []})
                            for dp in (surf.get("documented_paths") or []):
                                _add_live_ep_locked({"method": "GET", "url": str(dp), "source": "openapi", "parameters": data.get("parameters") or []})
                    for form in (data.get("forms") or []):
                        if isinstance(form, dict):
                            inps = [str(i.get("name")) for i in (form.get("inputs") or []) if isinstance(i, dict) and i.get("name")]
                            _add_live_ep_locked({"method": form.get("method") or "GET", "url": form.get("action") or "/", "source": f"{tool_name}:form", "parameters": inps})
                    for hu in (data.get("urls") or []):
                        if isinstance(hu, dict) and hu.get("url"):
                            pvals = hu.get("parameter_values") if isinstance(hu.get("parameter_values"), dict) else {}
                            _add_live_ep_locked({"method": "GET", "url": str(hu["url"]), "source": f"archive:{hu.get('source', 'cdx')}", "parameters": sorted(pvals.keys()), "status_code": hu.get("status")})
                    for ar_sm in (data.get("archived_sitemaps") or []):
                        su = str(ar_sm or "").strip()
                        if su and su not in seen_live_sitemaps:
                            seen_live_sitemaps.add(su)
                            live_sitemaps.append(su)
                    for p in (data.get("ports") or []):
                        if isinstance(p, dict) and p.get("port") is not None:
                            pkey = (p.get("port"), p.get("protocol", "tcp"))
                            if pkey not in seen_live_ports:
                                seen_live_ports.add(pkey)
                                live_services.append({"port": p.get("port"), "protocol": p.get("protocol", "tcp"), "name": p.get("service", "unknown"), "service": p.get("service", "unknown"), "version": p.get("version") or p.get("product") or ""})
                    sub_list = data.get("subdomains")
                    if isinstance(sub_list, dict):
                        for h, ips in sub_list.items():
                            hl = str(h).lower()
                            if hl and hl not in seen_live_subs:
                                seen_live_subs.add(hl)
                                live_subdomains.append({"hostname": hl, "subdomain": hl, "ips": list(ips or []), "sources": [tool_name]})
                    elif isinstance(sub_list, list):
                        for h in sub_list:
                            hl = str(h.get("subdomain") or h.get("hostname") if isinstance(h, dict) else h).lower()
                            if hl and hl not in seen_live_subs:
                                seen_live_subs.add(hl)
                                live_subdomains.append({"hostname": hl, "subdomain": hl, "ips": (h.get("ips") or []) if isinstance(h, dict) else [], "sources": [tool_name]})
                    for cand in (data.get("origin_candidates") or []):
                        if isinstance(cand, dict) and cand.get("hostname"):
                            hl = str(cand["hostname"]).lower()
                            if hl not in seen_live_subs:
                                seen_live_subs.add(hl)
                                live_subdomains.append({"hostname": hl, "subdomain": hl, "ips": [cand["ip"]] if cand.get("ip") else [], "sources": [cand.get("source") or tool_name], "origin_candidate": True})

                    ACTIVE_ASSESSMENT["endpoints"] = list(live_endpoints)
                    ACTIVE_ASSESSMENT["sitemap_urls"] = list(live_sitemaps)
                    ACTIVE_ASSESSMENT["sitemap_files"] = list(live_sitemap_files)
                    if live_services:
                        ACTIVE_ASSESSMENT["services"] = list(live_services)
                    if live_subdomains:
                        ACTIVE_ASSESSMENT["subdomains"] = list(live_subdomains)
                    if "discovery" in AGENTS_REGISTRY:
                        done_cnt = sum(1 for v in live_tool_runs.values() if v.get("status") != "running")
                        AGENTS_REGISTRY["discovery"].progress = min(92, 10 + done_cnt * 3)
                        AGENTS_REGISTRY["discovery"].last_action = f"Finished {tool_name} ({entry['status']})"

                try:
                    from app.graph.neo4j_client import neo4j_graph
                    kg = neo4j_graph.sync_assessment_graph(
                        target=state["target"],
                        domain=str(getattr(state.get("domain"), "value", state.get("domain")) or "web_app"),
                        services=live_services,
                        subdomains=live_subdomains,
                        origin_candidates=data.get("origin_candidates") or [],
                        front_end_cdn=data.get("front_end_cdn") or [],
                        sitemap_files=live_sitemap_files,
                        endpoints=live_endpoints,
                    )
                    ACTIVE_ASSESSMENT["knowledge_graph"] = kg
                    manager.broadcast_sync(f"[GRAPH_EVENT] {json.dumps(kg)}")
                except Exception:
                    pass

                manager.broadcast_sync(f"[TOOL_EVENT] {json.dumps(entry)}")
                dur = f" ({entry['duration_ms']}ms)" if entry.get("duration_ms") is not None else ""
                manager.broadcast_sync(f"[DISCOVERY 🔍] ✓ {tool_name} [{entry['status'].upper()}{dur}] | CMD: {entry['command']} | {entry['summary']}")

            # Run discovery with all configured tools and optional multi-role sessions off the event loop
            discovery_result = await asyncio.to_thread(
                discovery.run,
                target=state["target"],
                domain=state["domain"],
                profile=profile,
                auth_config=auth_config,
                runtime_headers=runtime_headers,
                auth_sessions=auth_sessions,
                on_event=on_discovery_event,
                on_tool_result=on_discovery_tool_result,
            )

            # Parse results into MVb format
            state["assets"] = [{"host": state["target"], "ip": discovery_result.get("ip")}]
            state["open_ports"] = discovery_result.get("open_ports", [])
            state["services"] = discovery_result.get("detected_services", [])
            state["endpoints"] = discovery_result.get("endpoints", [])
            state["technologies"] = discovery_result.get("technologies", [])
            state["subdomains"] = discovery_result.get("subdomains", [])
            state["origin_candidates"] = discovery_result.get("origin_candidates", [])
            state["front_end_cdn"] = discovery_result.get("front_end_cdn", [])
            state["dns_records"] = discovery_result.get("dns_records", {})
            state["historical_urls"] = discovery_result.get("historical_urls", [])
            state["sitemap_urls"] = discovery_result.get("sitemap_urls", [])
            state["sitemap_files"] = discovery_result.get("sitemap_files", [])
            state["tool_runs"] = discovery_result.get("tool_runs", list(live_tool_runs.values()))
            state["takeover_candidates"] = discovery_result.get("takeover_candidates", [])
            state["access_matrix"] = discovery_result.get("access_matrix", [])
            state["cross_role_diff"] = discovery_result.get("cross_role_diff", [])
            state["discovery_contract"] = discovery_result.get("discovery_contract")
            state["web_inventory"] = discovery_result.get("web_inventory")
            state["tool_results"] = discovery_result.get("tool_results", {})

            state["host_observations"] = [
                {"host": state["target"], "observation": f"Service {s.get('name', '')} running on port {s.get('port', '')}", "confidence": "HIGH"}
                for s in state["services"] if isinstance(s, dict)
            ]
            state["relationship_proposals"] = [
                {"from": state["target"], "rel": "RUNS_SERVICE", "to": f"{s.get('name', 'service')}:{s.get('port', 0)}"}
                for s in state["services"] if isinstance(s, dict)
            ]
            state["uncertainties"] = [
                f"Banner version unverified for port {s.get('port')}"
                for s in state["services"] if isinstance(s, dict) and not s.get("version")
            ]
            state["unassessed_targets"] = []

            # Create evidence refs
            state["evidence_refs_updated"] = [f"discovery_{state['assessment_id']}"]
            state["artifact_refs"] = [f"inventory_{state['assessment_id']}"]

            # Legacy compatibility
            state["findings"] = discovery_result.get("findings", [])

            # Live publish to global registry & active assessment so UI receives immediately
            try:
                from app.agents.registry import STORED_FINDINGS, ACTIVE_ASSESSMENT, AGENTS_REGISTRY
                from app.schemas.assessment import AgentStatus
                existing_titles = {getattr(f, 'title', None) for f in STORED_FINDINGS}
                for f in state["findings"]:
                    t = getattr(f, 'title', None) or (f.get('title') if isinstance(f, dict) else None)
                    if t and t not in existing_titles:
                        STORED_FINDINGS.append(f)
                        existing_titles.add(t)
                ACTIVE_ASSESSMENT["services"] = state["services"]
                ACTIVE_ASSESSMENT["assets"] = state["assets"]
                ACTIVE_ASSESSMENT["endpoints"] = state["endpoints"]
                ACTIVE_ASSESSMENT["technologies"] = state["technologies"]
                ACTIVE_ASSESSMENT["subdomains"] = state["subdomains"]
                ACTIVE_ASSESSMENT["origin_candidates"] = state["origin_candidates"]
                ACTIVE_ASSESSMENT["front_end_cdn"] = state["front_end_cdn"]
                ACTIVE_ASSESSMENT["dns_records"] = state["dns_records"]
                ACTIVE_ASSESSMENT["historical_urls"] = state["historical_urls"]
                ACTIVE_ASSESSMENT["sitemap_urls"] = state.get("sitemap_urls", [])
                ACTIVE_ASSESSMENT["sitemap_files"] = state.get("sitemap_files", [])
                if state.get("tool_runs"):
                    ACTIVE_ASSESSMENT["tool_runs"] = state["tool_runs"]
                ACTIVE_ASSESSMENT["takeover_candidates"] = state["takeover_candidates"]
                ACTIVE_ASSESSMENT["access_matrix"] = state["access_matrix"]
                ACTIVE_ASSESSMENT["cross_role_diff"] = state["cross_role_diff"]
                try:
                    from app.graph.neo4j_client import neo4j_graph
                    kg = neo4j_graph.sync_assessment_graph(
                        target=state["target"],
                        domain=str(getattr(state.get("domain"), "value", state.get("domain")) or "web_app"),
                        services=state.get("services"),
                        subdomains=state.get("subdomains"),
                        origin_candidates=state.get("origin_candidates"),
                        front_end_cdn=state.get("front_end_cdn"),
                        technologies=state.get("technologies"),
                        sitemap_files=state.get("sitemap_files"),
                        endpoints=state.get("endpoints"),
                        findings=state.get("findings"),
                    )
                    ACTIVE_ASSESSMENT["knowledge_graph"] = kg
                    state["graph_context_ref"] = f"kg:{state['assessment_id']}:{len(kg.get('nodes', []))}nodes"
                    await manager.broadcast(f"[GRAPH_EVENT] {json.dumps(kg)}")
                except Exception as kg_err:
                    logger.warning(f"Knowledge graph discovery sync failed: {kg_err}")

                if "discovery" in AGENTS_REGISTRY:
                    AGENTS_REGISTRY["discovery"].status = AgentStatus.COMPLETED
                    AGENTS_REGISTRY["discovery"].progress = 100
            except Exception as reg_err:
                logger.warning(f"Failed to update registry in discovery node: {reg_err}")

            await manager.broadcast(f"[DISCOVERY 🔍] Inventory complete - {len(state['services'])} services detected")
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [f"Discovery: {len(state['services'])} services discovered"]
            state["agent_results"]["discovery"] = {"status": "completed", "services_count": len(state["services"])}
            state["status"] = "DONE"

        except Exception as e:
            error_msg = f"Discovery failed: {str(e)}"
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [error_msg]
            await manager.broadcast(f"[DISCOVERY 🔍] ERROR: {error_msg}")
            state["status"] = "FAILED"
            state["agent_results"]["discovery"] = {"status": "failed", "error": str(e)}

        return state

    async def _pentesting_node(self, state: SecurityState) -> SecurityState:
        """
        Pentesting Agent (Agent 03)
        Research issues, form hypotheses, choose checks and interpret evidence.
        """
        from app.agents.pentesting_agent import PentestingAgent

        await manager.broadcast(f"[PENTESTING 🔴] Testing vulnerabilities based on discovered services")
        state["current_agent"] = "pentesting"

        try:
            pentesting = PentestingAgent()

            def on_pentest_event(event_text: str):
                manager.broadcast_sync(f"[PENTESTING 🔴] {event_text}")

            # Run real NVD/OSV/CIRCL + Hypothesis/TestPlan + Nuclei + active probing
            pentest_result = await pentesting.run(state, on_event=on_pentest_event)

            # Parse results into MVb format
            state["hypotheses"] = pentest_result.get("hypotheses", [])
            state["applicability_assessment"] = pentest_result.get("applicability_assessment", [])
            state["finding_proposals"] = pentest_result.get("finding_proposals", pentest_result.get("findings", []))
            state["impact_assessment"] = pentest_result.get("impact_assessment", [])
            state["test_plan"] = pentest_result.get("test_plan", [])
            state["execution_results"] = pentest_result.get("execution_results", [])
            state["attack_vectors"] = pentest_result.get("attack_vectors", [])
            state["capability_gaps"] = pentest_result.get("capability_gaps", [])

            # Create evidence refs
            state["evidence_refs_updated"] = state.get("evidence_refs_updated", []) + [f"pentest_{state['assessment_id']}"]
            state["artifact_refs"] = state.get("artifact_refs", []) + [f"findings_{state['assessment_id']}"]

            # Legacy compatibility
            state["findings"] = state.get("findings", []) + state["finding_proposals"]

            # Live publish to global registry & active assessment so UI receives immediately
            try:
                from app.agents.registry import STORED_FINDINGS, ACTIVE_ASSESSMENT, AGENTS_REGISTRY
                from app.schemas.assessment import AgentStatus
                existing_titles = {getattr(f, 'title', None) for f in STORED_FINDINGS}
                for f in state["finding_proposals"]:
                    t = getattr(f, 'title', None) or (f.get('title') if isinstance(f, dict) else None)
                    if t and t not in existing_titles:
                        STORED_FINDINGS.append(f)
                        existing_titles.add(t)
                ACTIVE_ASSESSMENT["hypotheses"] = state.get("hypotheses", [])
                ACTIVE_ASSESSMENT["applicability_assessment"] = state.get("applicability_assessment", [])
                ACTIVE_ASSESSMENT["test_plan"] = state.get("test_plan", [])
                ACTIVE_ASSESSMENT["attack_vectors"] = state.get("attack_vectors", [])
                ACTIVE_ASSESSMENT["impact_assessment"] = state.get("impact_assessment", [])
                ACTIVE_ASSESSMENT["capability_gaps"] = state.get("capability_gaps", [])
                ACTIVE_ASSESSMENT["finding_proposals"] = state.get("finding_proposals", [])
                try:
                    from app.graph.neo4j_client import neo4j_graph
                    kg = neo4j_graph.sync_assessment_graph(
                        target=state["target"],
                        domain=str(getattr(state.get("domain"), "value", state.get("domain")) or "web_app"),
                        services=state.get("services"),
                        findings=state.get("finding_proposals"),
                        hypotheses=state.get("hypotheses"),
                    )
                    ACTIVE_ASSESSMENT["knowledge_graph"] = kg
                    await manager.broadcast(f"[GRAPH_EVENT] {json.dumps(kg)}")
                except Exception:
                    pass
                if "pentesting" in AGENTS_REGISTRY:
                    AGENTS_REGISTRY["pentesting"].status = AgentStatus.COMPLETED
                    AGENTS_REGISTRY["pentesting"].progress = 100
            except Exception as reg_err:
                logger.warning(f"Failed to update registry in pentesting node: {reg_err}")

            await manager.broadcast(f"[PENTESTING 🔴] Testing complete - {len(state['finding_proposals'])} findings proposed")
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [f"Pentesting: {len(state['finding_proposals'])} findings proposed"]
            state["agent_results"]["pentesting"] = {"status": "completed", "findings_count": len(state["finding_proposals"])}
            state["status"] = "DONE"

        except Exception as e:
            error_msg = f"Pentesting failed: {str(e)}"
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [error_msg]
            await manager.broadcast(f"[PENTESTING 🔴] ERROR: {error_msg}")
            state["status"] = "FAILED"
            state["agent_results"]["pentesting"] = {"status": "failed", "error": str(e)}

        return state

    async def _patch_node(self, state: SecurityState) -> SecurityState:
        """
        Patch Agent (Agent 04)
        Prepare a version-bound change that addresses the root cause.
        """
        from app.agents.patch_agent import PatchAgent

        await manager.broadcast(f"[PATCH 🛠️] Preparing patch proposals for confirmed findings")
        state["current_agent"] = "patch"

        try:
            patch_agent = PatchAgent()
            # Run patch analysis
            patch_result = await patch_agent.run(state)

            # Parse results into MVb format
            state["proposal_id"] = patch_result.get("proposal_id")
            state["proposal_version"] = patch_result.get("proposal_version", "v1.0")
            state["exact_change_ref"] = patch_result.get("exact_change_ref")
            state["repair_rationale"] = patch_result.get("repair_rationale")
            state["verification_plan"] = patch_result.get("verification_plan", {})
            state["application_plan"] = patch_result.get("application_plan", {})
            state["rollback_plan"] = patch_result.get("rollback_plan", {})

            # Create evidence refs
            state["evidence_refs_updated"] = state.get("evidence_refs_updated", []) + [f"patch_{state['assessment_id']}"]
            state["artifact_refs"] = state.get("artifact_refs", []) + [f"proposal_{state['assessment_id']}"]

            await manager.broadcast(f"[PATCH 🛠️] Patch proposals prepared - {len(state.get('finding_proposals', []))} findings addressed")
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [f"Patch: {len(state.get('finding_proposals', []))} proposals prepared"]
            state["agent_results"]["patch"] = {"status": "completed", "proposals_count": len(state.get("finding_proposals", []))}
            state["status"] = "DONE"

            try:
                from app.agents.registry import ACTIVE_ASSESSMENT, AGENTS_REGISTRY
                from app.schemas.assessment import AgentStatus
                ACTIVE_ASSESSMENT["patch_proposals"] = state.get("repair_rationale")
                try:
                    from app.graph.neo4j_client import neo4j_graph
                    kg = neo4j_graph.sync_assessment_graph(
                        target=state["target"],
                        domain=str(getattr(state.get("domain"), "value", state.get("domain")) or "web_app"),
                        patch_proposals=state.get("repair_rationale"),
                    )
                    ACTIVE_ASSESSMENT["knowledge_graph"] = kg
                    await manager.broadcast(f"[GRAPH_EVENT] {json.dumps(kg)}")
                except Exception:
                    pass
                if "patch" in AGENTS_REGISTRY:
                    AGENTS_REGISTRY["patch"].status = AgentStatus.COMPLETED
                    AGENTS_REGISTRY["patch"].progress = 100
            except Exception:
                pass

        except Exception as e:
            error_msg = f"Patch failed: {str(e)}"
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [error_msg]
            await manager.broadcast(f"[PATCH 🛠️] ERROR: {error_msg}")
            state["status"] = "FAILED"
            state["agent_results"]["patch"] = {"status": "failed", "error": str(e)}

        return state

    async def _retest_node(self, state: SecurityState) -> SecurityState:
        """
        Retest Agent (Agent 05)
        Independently verify security, related variations and normal operation.
        """
        from app.agents.retest_agent import RetestAgent

        await manager.broadcast(f"[RETEST ✅] Verifying fixes and security posture")
        state["current_agent"] = "retest"

        try:
            retest_agent = RetestAgent()
            # Run retest verification
            retest_result = await retest_agent.run(state)

            # Parse results into MVb format
            state["verification_plan_result"] = retest_result.get("verification_plan", {})
            state["security_check_results"] = retest_result.get("security_check_results", [])
            state["functional_check_results"] = retest_result.get("functional_check_results", [])
            state["verdict"] = retest_result.get("verdict", "INCONCLUSIVE")
            state["closure_recommendation"] = retest_result.get("closure_recommendation")

            # Create evidence refs
            state["evidence_refs_updated"] = state.get("evidence_refs_updated", []) + [f"retest_{state['assessment_id']}"]
            state["artifact_refs"] = state.get("artifact_refs", []) + [f"verification_{state['assessment_id']}"]

            await manager.broadcast(f"[RETEST ✅] Verification complete - Verdict: {state['verdict']}")
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [f"Retest: Verdict {state['verdict']}"]
            state["agent_results"]["retest"] = {"status": "completed", "verdict": state["verdict"]}

            try:
                from app.agents.registry import ACTIVE_ASSESSMENT, AGENTS_REGISTRY
                from app.schemas.assessment import AgentStatus
                ACTIVE_ASSESSMENT["retest_verdict"] = state["verdict"]
                try:
                    from app.graph.neo4j_client import neo4j_graph
                    kg = neo4j_graph.sync_assessment_graph(
                        target=state["target"],
                        domain=str(getattr(state.get("domain"), "value", state.get("domain")) or "web_app"),
                        retest_verdict=state["verdict"],
                    )
                    ACTIVE_ASSESSMENT["knowledge_graph"] = kg
                    await manager.broadcast(f"[GRAPH_EVENT] {json.dumps(kg)}")
                except Exception:
                    pass
                if "retest" in AGENTS_REGISTRY:
                    AGENTS_REGISTRY["retest"].status = AgentStatus.COMPLETED
                    AGENTS_REGISTRY["retest"].progress = 100
            except Exception:
                pass

            # Contract compliance: set gate and status based on retest outcome
            if state["verdict"] == "FAIL":
                state["status"] = "NEEDS_REVIEW"
                state["required_gate"] = "REVIEW"
                state["concise_rationale"] = "Retest failed: verified vulnerability persists; review or repatch required."
            else:
                state["status"] = "DONE"
                state["required_gate"] = None
                state["concise_rationale"] = "Verification passed: security controls confirmed."

        except Exception as e:
            error_msg = f"Retest failed: {str(e)}"
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [error_msg]
            await manager.broadcast(f"[RETEST ✅] ERROR: {error_msg}")
            state["status"] = "FAILED"
            state["agent_results"]["retest"] = {"status": "failed", "error": str(e)}

        return state

    async def _reporting_node(self, state: SecurityState) -> SecurityState:
        """
        Reporting & Memory Agent (Agent 06)
        Produce traceable reports and reviewed reusable knowledge.
        """
        from app.agents.reporting_agent import ReportingAgent

        await manager.broadcast(f"[REPORTING 📊] Generating final report and memory proposals")
        state["current_agent"] = "reporting"

        try:
            reporting_agent = ReportingAgent()
            # Generate report
            report_result = await reporting_agent.run(state)

            # Parse results into MVb format
            state["report_snapshot"] = report_result.get("report_snapshot")
            state["findings_summary"] = report_result.get("findings_summary", {})
            state["coverage_summary"] = report_result.get("coverage_summary", {})
            state["remediation_summary"] = report_result.get("remediation_summary", {})
            state["execution_timeline"] = state.get("execution_log", [])
            state["memory_proposals"] = report_result.get("memory_proposals", [])

            # Create evidence refs
            state["evidence_refs_updated"] = state.get("evidence_refs_updated", []) + [f"report_{state['assessment_id']}"]
            state["artifact_refs"] = state.get("artifact_refs", []) + [f"report_{state['assessment_id']}"]

            await manager.broadcast(f"[REPORTING 📊] Report generated - {len(state['execution_timeline'])} events recorded")
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + ["Reporting: Final report generated"]
            state["agent_results"]["reporting"] = {"status": "completed", "report_generated": True}
            state["status"] = "DONE"

        except Exception as e:
            error_msg = f"Reporting failed: {str(e)}"
            current_log = state.get("execution_log", [])
            state["execution_log"] = current_log + [error_msg]
            await manager.broadcast(f"[REPORTING 📊] ERROR: {error_msg}")
            state["status"] = "FAILED"
            state["agent_results"]["reporting"] = {"status": "failed", "error": str(e)}

        return state

    async def run_assessment(
        self,
        target: str,
        domain: str,
        environment: str = "real",
        auto_fix: bool = False,
        discovery_profile: str = "web",
        auth_config: Optional[Dict[str, Any]] = None,
        runtime_headers: Optional[Dict[str, str]] = None,
        auth_sessions: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Run the complete 6-agent MVP assessment workflow per MVb specification.
        """
        assessment_id = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        logger.info(f"[CHIEF] Starting assessment {assessment_id} for {target} (Profile: {discovery_profile})")

        # Initialize state with MVb common fields
        initial_state: SecurityState = {
            # Common fields
            "workspace_id": f"ws_{assessment_id}",
            "run_id": f"run_{assessment_id}",
            "task_id": f"task_{assessment_id}",
            "environment_id": f"env_{assessment_id}",
            "environment_kind": environment.upper(),
            "objective": "Complete security assessment",
            "selected_stages": ["discovery", "pentesting", "patch", "retest", "reporting"],
            "scope_ref": f"scope_{assessment_id}",
            "context_refs": [],
            "evidence_refs": [],
            "available_capabilities": {"nmap": True, "nvd": True, "burp": False, "metasploit": False},
            "remaining_budget": {"time": 600, "operations": 1000, "tokens": 100000},

            # Orchestrator-specific
            "run_request": {
                "mode": "FULL",
                "endpoint": target,
                "repair_preference": "manual",
                "discovery_profile": discovery_profile,
                "auth_config": auth_config,
                "runtime_headers": runtime_headers,
                "auth_sessions": auth_sessions,
            },
            "target_refs": [target],
            "workflow_state": {},
            "agent_result_refs": {},
            "prerequisite_state": {"connectivity": True, "target_identity": True},
            "pending_decisions": [],

            # Discovery-specific
            "target_seeds": [target],
            "discovery_limits": {"ports": "common", "rate": "fast"},
            "known_inventory_refs": [],
            "access_profiles": [],
            "network_context": {"source": "local"},
            "discovery_questions": [],

            # Pentesting-specific
            "asset_inventory_ref": "",
            "graph_context_ref": "",
            "research_records": [],
            "expected_behavior": {},
            "previous_test_refs": [],
            "validation_limits": {"effects": "read-only"},

            # Patch-specific
            "confirmed_finding_ref": "",
            "root_cause_context": {},
            "current_state_ref": "",
            "required_functionality": {},
            "repair_options": [],
            "management_capabilities": {},
            "verification_environment": environment.upper(),
            "recovery_context": {"backup_available": False},

            # Retest-specific
            "original_finding_ref": "",
            "change_ref": "",
            "current_target_state_ref": "",
            "independent_expectations": {},
            "related_variations": [],
            "access_and_health_context": {},
            "verification_purpose": "post-change",

            # Reporting-specific
            "run_summary_ref": "",
            "inventory_and_graph_refs": [],
            "finding_refs": [],
            "coverage_records": {},
            "remediation_history_refs": [],
            "event_refs": [],
            "report_requirements": {"format": "json", "audience": "technical"},
            "approved_memory_refs": [],

            # Common output fields
            "status": "MORE_WORK",
            "artifact_refs": [],
            "evidence_refs_updated": [],
            "proposed_actions": [],
            "assumptions": [],
            "coverage_gaps": [],
            "required_gate": None,
            "concise_rationale": None,
            "next_objective": None,

            # Agent-specific outputs
            "plan_version": None,
            "tasks": [],
            "dependencies": [],
            "priorities": [],
            "next_task": None,
            "plan_changes": [],
            "stop_or_wait_reason": None,

            "assets": [],
            "services": [],
            "host_observations": [],
            "relationship_proposals": [],
            "observation_provenance": [],
            "uncertainties": [],
            "unassessed_targets": [],

            "hypotheses": [],
            "applicability_assessment": [],
            "test_plan": {},
            "finding_proposals": [],
            "impact_assessment": {},
            "follow_up_requests": [],
            "capability_gaps": [],
            "cleanup_obligations": [],

            "proposal_id": None,
            "proposal_version": None,
            "base_state_digest": None,
            "exact_change_ref": None,
            "repair_rationale": None,
            "alternatives_and_limits": None,
            "verification_plan": {},
            "application_plan": {},
            "rollback_plan": {},
            "verification_result_refs": [],

            "verification_plan_result": {},
            "security_check_results": [],
            "variation_check_results": [],
            "functional_check_results": [],
            "control_and_health_results": [],
            "tested_state_ref": None,
            "verdict": None,
            "closure_recommendation": None,

            "report_snapshot": None,
            "findings_summary": {},
            "evidence_links": [],
            "coverage_summary": {},
            "remediation_summary": {},
            "execution_timeline": [],
            "memory_proposals": [],
            "review_requirements": [],

            # Legacy compatibility
            "target": target,
            "domain": domain,
            "auto_fix": auto_fix,
            "findings": [],
            "current_agent": "orchestrator",
            "agent_results": {},
            "execution_log": [],
            "assessment_id": assessment_id
        }

        try:
            final_state = await self.app.ainvoke(initial_state)
            return {
                "status": "completed",
                "assessment_id": assessment_id,
                "target": target,
                "final_state": final_state,
                "total_findings": len(final_state["findings"]),
                "execution_log": final_state["execution_log"]
            }
        except Exception as e:
            logger.error(f"Assessment workflow failed: {e}")
            return {
                "status": "failed",
                "assessment_id": assessment_id,
                "target": target,
                "error": str(e),
                "execution_log": initial_state["execution_log"]
            }


# Global instance
chief_agent_instance = ChiefSecurityAgent()
