# A04 Patch Agent - additive Web domain

This package extends the existing Patch Agent. It imports the same LangGraph,
strict Draft, research interface, proposal hashing, revision/verification loop,
`agentic-v1` handoff, recommendation service and deterministic apply boundary.
Existing Network source files, commands and schemas are unchanged.

## Standalone commands

```sh
cd ~/Desktop/SentinelX_AI
.venv/bin/python -m app.agents.patch.web --family WEB_ACCESS_CONTROL --delivery report
.venv/bin/python -m app.agents.patch.web --family WEB_SQLI --delivery apply-twin
.venv/bin/python -m app.agents.patch.web --planner ollama --model qwen3.5:2b --family WEB_ACCESS_CONTROL --research live --delivery report
.venv/bin/python -m pytest tests/agents tests/unit -q
```

`--planner lab` is a deterministic test planner. `--planner ollama` uses the
installed local model without an API key; there is no automatic model fallback.
`--research live` requires public remediation research; `optional` records gaps
and continues, and the default `off` makes no public requests. Public CVE/product
lookup without patching is supported by `--research-only`; fixture identifiers
cannot be invented and attached to the lab's accepted finding.

Native thinking remains opt-in, as in Network. Web's CLI additionally accepts
`--max-output-tokens 8192 --model-timeout 600 --thinking on` for bounded experiments.
This does not guarantee better proposals; incomplete JSON is still rejected.
The default is thinking off with the same existing native Ollama adapter.

The old command `python -m app.agents.patch --family TLS` still selects Network.
No existing callers need to change imports or request schemas.

## Bundled reviewed repairs

| Family | Exact controlled change | Independent HTTP checks |
| --- | --- | --- |
| `WEB_ACCESS_CONTROL` | Server-side ownership/admin policy in `src/access.py` | Cross-user denial; owner/admin access; unauthenticated rejection |
| `WEB_SQLI` | Parameter binding in `src/search.py` | Literal queries, injection-shaped input and quoted normal data |
| `WEB_XSS` | HTML text-context escaping in `src/render.py` | Inert markup is escaped; harmless text preserved |
| `WEB_CSRF` | Session-bound token comparison in `src/csrf.py` | Missing/wrong token denied; valid write permitted; unauthenticated request denied |
| `WEB_COOKIE` | Reviewed flags in `config/session.json` | Secure/HttpOnly/SameSite in Set-Cookie; normal response |
| `WEB_HEADERS` | Reviewed headers in `config/headers.json` | Header values across relevant responses and application health |
| `WEB_REDIRECT` | Owner-approved local destinations in `src/redirect.py` | External/protocol-relative destinations constrained; allowed local destination preserved |

These are seven supported repair families, not universal Web vulnerability
coverage. Cookie flags, embedding policy, authorization rules and HTML contexts
are specific to the supplied owner intent; do not reuse them blindly elsewhere.
Dependency advisory research works through OSV, but there is no generic package
installer or dependency-upgrade compatibility claim. Unsupported frameworks,
SQL dialects, DOM/script-context XSS, SSRF and other unsupported cases require
reviewed capabilities and independent tests or a GUIDANCE_ONLY result.

`WebCapabilityRegistry` accepts further trusted `WebRepair` versions. Each
strategy binds a precise before/after source/config transformation. The model
selects a reviewed transformation and explains it; it cannot execute arbitrary
new code or shell commands. Equivalent formatting/quotes are checked by Python AST
or strict JSON-data comparison; the service then materializes the registered exact
source bytes. Executable logic outside that reviewed transformation is rejected.
Production support for a framework means supplying
appropriate reviewed transformations, a resolver and its actual runner/tests.

## Input and PDF mapping

`WebPatchInput` is a new role-specific wrapper. `patch` contains the existing
`PatchInput` unchanged and `research_query.domain` must be `WEB`. Web source
snapshots contain exact UTF-8 file contents under normalized relative paths.
They are bound to the component, build revision, SHA-256 state, owned paths,
affected endpoints, role intent and property-specific Twin fidelity.

| PDF field | Executable source |
| --- | --- |
| `confirmed_finding_ref` | Resolved upstream reference plus `patch.finding` and proof refs |
| `root_cause_context` | `patch.finding.root_cause` + `web_context.trust_boundary` |
| `current_state_ref` | Reference plus `patch.snapshot`; resource/build must match Web context |
| `required_functionality` | Reference plus `patch.normal_use_rules`, independent checks, endpoints and roles |
| `repair_options` | `patch.repair_guidance`, registered transformations and public research bundle |
| `management_capabilities` | Reviewed/versioned `patch.capabilities`, registry and allowed source paths |
| `verification_environment` | Existing verification environment fields + `web_context.twin_properties` |
| `recovery_context` | Reference plus `patch.recovery_constraints` and inverse source changes |

The four required context references must be present in `patch.context_refs`.
That structural check is not proof of access: the trusted backend resolver must
authenticate and authorize every reference, origin, identity, stage and scope.
Credentials, session secrets and unrelated repository files must never enter
the model context. Only public product/package identifiers go to research.

## Outputs and handoffs

`WebPatchService.prepare()` returns `WebExecutionReport`:

- `core` contains the unchanged `ExecutionReport` and strict `agentic-v1` result.
- `web_context_ref` binds the full accepted Web context to the exact decision and result.
- `web_proposal_refs` point to PDF-compatible `WebPatchProposal` views.

Every view includes immutable proposal identity/version, finding/target refs,
origin/component/build, base digest, `exact_change_ref`, rationale, alternatives,
verification/application/recovery plans and actual verification references.
`web_exact_change` holds unified code/config diffs and before/after hashes. The
core proposal remains the authoritative execution artifact; the view is not a
second command. Extra Web records are referenced in `artifact_refs`, without
adding fields to the common envelope. Draft payloads never assign storage IDs.

`DONE` means preparation/preverification finished. The existing decision offers
REPORT_ONLY and, when verified and permitted, APPLY_TWIN or APPLY_REAL. Reporting
receives a structured recommendation; applying records observed effects and
requests independent post-change Retest, never automatic finding closure.

`WebPatchApplicationService` requires the original `web_context_ref` and rechecks
the request, origin/build/role context and reviewed transformation before delegating
to `PatchApplicationService`. The deployed gateway must atomically authorize
current scope/capability, lock the resource, compare fresh state, validate exact
Real approval, claim an idempotency key, validate evidence ownership and persist
the effect. Unknown writes require reconciliation, including when a new key is
submitted. Real application has no bundled production adapter or CLI shortcut.

## Web Twin and verification boundary

The bundled isolated app executes reviewed Python source and JSON config in
memory and issues actual HTTP requests through Starlette TestClient/ASGI. It
uses controlled users/data and an in-memory SQLite database, not an external
host. The verifier first demonstrates the original fixture weakness, then runs
independently defined SECURITY, VARIATION, FUNCTIONAL and COMPATIBILITY checks,
persists observations, reverses the source changes and checks restoration.

Only the exact bundled pre-reviewed source bytes are compiled. LLM-generated
arbitrary code is rejected before execution. The lab does not launch a browser,
perform TLS handshakes, deploy a repository, install dependencies or provide
production authentication. X-Lab-User is a synthetic test identity only. The
in-process gateway's locks/claims/cache do not survive restart; the team's actual
Digital Twin and backend must implement the same interfaces durably.

## Integration skeleton

```python
from app.agents.patch.web import (
    WebPatchInput, WebPatchService, WebPatchApplicationService,
    ResolvedWebContextGuard, WebCapabilityRegistry,
)
from app.agents.patch.research import ResearchRegistry
from app.agents.patch.web.research import WebResearcher

# These dependencies are supplied by trusted backend/Twin services.
request = WebPatchInput.model_validate(resolve_web_request(authenticated_task))
guard = ResolvedWebContextGuard(resolve_current_authorized_web_request)
registry = WebCapabilityRegistry(reviewed_framework_repairs)
researcher = WebResearcher()
try:
    report = WebPatchService(planner=model_gateway, guard=guard, store=artifact_store,
        registry=registry, verifier=web_twin_verifier,
        researcher=ResearchRegistry({'WEB': researcher})).prepare(request)
finally:
    researcher.close()

# UI renders the saved decision question/options. Backend resolves the choice.
application = WebPatchApplicationService(request=request,
    web_context_ref=report.web_context_ref, guard=guard, registry=registry,
    store=artifact_store, gateway=durable_application_gateway,
    twin_runner=actual_twin_runner, real_runner=approved_target_runner)
outcome_ref, outcome = application.decide(selection=validated_selection)
```

No public API accepts browser assertions that a finding/capability is approved.
The same core graph remains checkpoint-capable; the orchestrator must re-resolve
Web context on every dispatch/resume and tenant-bind checkpoint IDs. Register
`WebResearcher` for WEB alongside the unchanged Network provider when composing
a multi-domain runtime. There is no new second set of agents.

Schemas, examples and the field-by-field integration note are in
`docs/contracts/patch-web-v1/`. Regenerate with:

```sh
.venv/bin/python -m scripts.export_web_patch_contracts
```

Primary guidance used by the research provider:
[OWASP authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html),
[SQL injection](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html),
[XSS](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html),
[CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html),
[sessions](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html),
[headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html),
[redirects](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html).
