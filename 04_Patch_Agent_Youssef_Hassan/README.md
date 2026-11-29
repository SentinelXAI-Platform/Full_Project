# A04 Patch Agent - Network implementation

Python + LangGraph proposal role. Reuses the existing starting implementation,
with bounded revision, strict contracts, live-context guards and independent
preverification. This is an internal subgraph, not a public API accepting claimed
`confirmed` or `reviewed` flags from a browser.

## Run now

```sh
.venv/bin/python -m app.agents.patch --family TLS
.venv/bin/python -m app.agents.patch --family TLS --delivery report
.venv/bin/python -m app.agents.patch --family TLS --delivery apply-twin
.venv/bin/python -m pytest tests/agents/test_patch.py -q
```

Other offline fixture families: `SSH`, `FIREWALL`, `PACKAGE`. The CLI is explicitly
an **offline typed-configuration lab**. It saves private artifacts, executes
independent predicates and inverse changes, and verifies restoration. It does
not run a model, Linux service, TLS handshake or network probe. These fixtures
exercise the role, not real-target acceptance or complete Network coverage.

## Files and workflow

- `contracts.py`: input, draft, immutable version-bound proposal, feedback/result.
- `agent.py`: preflight -> research -> propose -> validate -> verify -> revise or finish.
- `research.py`: bounded Network research from NVD, OSV, selected vendor advisories
  and maintained Network guidance. `ResearchRegistry` accepts later domain providers.
- `guard.py`: authoritative resolver adapter, rechecked before/after planning,
  before/after verification and when resuming a model node.
- `planner.py`: provider-neutral structured chat-model adapter, with hashed
  audit records and no exposed target tools.
- `service.py`: persist artifacts and build the unchanged `agentic-v1` envelope.
- `application.py`: deterministic report/apply decision boundary and trusted gateway/runner contracts.
- `storage.py`: private local artifact store for lab/CLI use.
- `lab.py`: explicitly synthetic strategies, independent controls and an in-process Twin application adapter.

Each executable proposal has a capability/version, exact typed before/after
changes, source revision and SHA-256, checks, application/recovery steps, inverse
changes, alternatives, limitations and explicit approval requirements. Histories
retain failed proposals. No-progress detection compares the executable change,
so changing explanatory wording cannot bypass the retry budget.

`DONE` means preparation (and requested preverification) finished. It never means
approved, applied or resolved. The role cannot apply a Real patch or close a finding.
Guidance-only results have no executable change and require review.

## Choose report or application

`PatchService.prepare()` now persists a `patch_decision_request` and returns its
`decision_request_ref` in `ExecutionReport`. The Orchestrator/UI renders the saved
`question` and `options`: `REPORT_ONLY` is always present; `APPLY_TWIN` or
`APPLY_REAL` is offered only for an accepted executable proposal with passing
independent Twin preverification and an authorized `PATCH_APPLY` stage. The agent-result envelope remains unchanged;
the decision request is a separate artifact in `artifact_refs`.

Submit a `PatchSelection` with the decision reference, one of its options, a
stable idempotency key and (for Real) an exact approval reference. Call
`PatchApplicationService.decide(workspace_id=..., environment_id=...,
selection=...)`. Its returned `ApplicationOutcome` is a separate persisted
artifact. `REPORT_ONLY` persists a structured `patch_recommendation` for the
Reporting Agent, records its reference in the outcome, and never calls a
runner. `APPLIED` records observed state and evidence and sets `retest_required`;
it does not close the finding. `RECONCILE_REQUIRED` means the runner effect is
uncertain and the same command must not be retried blindly.

The backend must inject an `ApplicationGateway` that atomically re-resolves
authorization and capability, compares fresh current state, validates a Twin
policy or exact unexpired Real approval bound to the workspace, target,
environment and proposal digest, locks the resource, and durably claims the
idempotency key before dispatch. It must keep unknown claims blocked until
reconciled. Inject a `twin_runner` or `real_runner` for its environment; the
runner implements reviewed typed capabilities, produces observed state plus
same-tenant evidence, and never accepts arbitrary model commands. The gateway
must validate evidence ownership on completion and persist the actual outcome.
No production gateway or target runner is bundled here.

`--delivery report` and `--delivery apply-twin` demonstrate the contract with
the process-local typed-configuration fixture. They do not reach a Digital Twin
service, Linux host, or real network target. The future Digital Twin supplies
its own durable gateway and runner adapter; a Real target additionally needs an
exact human-approved change and current-state/recovery controls. There is no
CLI switch that can apply to a Real target.

## Team integration

```python
from app.agents.patch import PatchService
from app.agents.patch.guard import ResolvedContextGuard
from app.agents.patch.planner import StructuredModelPlanner

planner = StructuredModelPlanner(
    configured_chat_model, model_name="your-pinned-model", audit_sink=save_call_record)
guard = ResolvedContextGuard(resolve_authorized_patch_context)
service = PatchService(planner=planner, guard=guard,
                       verifier=trusted_runner_bridge, store=workspace_artifact_store)
report = service.prepare(resolved_patch_input)
# Persist report.agent_result; show report.decision_request_ref in the UI.
```

The variables in this example are integration dependencies, not bundled provider
credentials or existing services. Configure the model's finite timeout, retry,
output-token and spend limits in the gateway; the graph enforces call/verification
counts and wall-clock checks between operations. Do not put secrets in resolved
context or expose graph state through unrestricted event streaming.

### Input mapping from the team document

| Team reference | Executable input |
| --- | --- |
| common identifiers, scope, environment | `binding` |
| confirmed_finding_ref and root_cause_context | resolved `finding` with proof refs |
| current_state_ref | resolved `snapshot`, digest verified from resource/revision/values |
| required_functionality | `normal_use_rules` and independent `checks` |
| repair_options | `repair_guidance` + `research_source_refs` |
| live public research | `research_mode` + `research_query`; only public product identifiers leave the workspace |
| management_capabilities | reviewed/versioned `capabilities` |
| verification_environment | verification environment ID/kind/readiness |
| recovery_context | `recovery_constraints` and capability rollback support |
| context/evidence and remaining budget | refs + `max_attempts`, `max_verifications`, `max_duration_seconds` |

Role records are separate artifacts, not extra fields in the strict common result.
The initial two source files were not a released contract; schemas in
`docs/contracts/patch-v1/` describe this implementation. Synchronize consumers
before use; never hand-copy incompatible schema variants.

### Resolver / store / verifier requirements

**Islam + Aya:** resolve finding, asset, proof, scope revision and capabilities from
authorized same-workspace storage. The guard must recheck current authorization,
ownership, selected stages, source freshness and resource state. Do not use a
no-op guard. `ResolvedContextGuard` calls the supplied resolver on every check
and refuses changed context. The resolver owns current tenant/evidence checks.

**Salem + Bakry:** verifier must use a suitable independently authorized Twin,
reviewed expectations, health/identity controls and real evidence uploads. Return
feedback bound to proposal digest, source binding, actual verification environment,
observed post-change state digest and every required check ID. Use proposal digest
as the idempotency key across restart and reconcile unknown effects before retry.
The lab cache is process-local and is not deployed recovery logic.

**Islam:** inject an immutable transactional workspace-aware artifact store;
`LocalArtifactStore` is only local laboratory persistence. Model-call records
reference the external gateway audit; no-model runs are explicitly labeled.
The service does not mount an API or modify the existing authentication stack.

### Checkpoint integration

`build_patch_graph(..., checkpointer=...)` accepts the project's PostgreSQL saver.
The caller binds thread IDs to workspace/run/task/environment, authenticates every
resume and prohibits cross-tenant checkpoint reuse. In-memory interruption/resume
is tested here; PostgreSQL/RLS resume acceptance is a platform integration task.

### Remaining external acceptance

A configured live model is available through the local Ollama CLI. Durable runner/evidence,
authoritative findings and real-target adapters are not yet implemented by the surrounding platform. Supply these dependencies to
exercise the same graph on real supported services. Real approval/application,
resource locks, partial-write reconciliation, deployed rollback and post-change
Retest belong to backend/runner services; lab success does not establish them.
No milestone or whole-domain acceptance is claimed by this delivery.

## Local Ollama: qwen3.5:2b

The native adapter in `ollama.py` uses the installed `httpx` dependency, Ollama
`/api/chat`, Draft JSON Schema, temperature zero and optional model thinking. Local
Ollama needs no API key. The model proposes the change; independent lab predicates
still determine whether it passes. There is no fallback to LabPlanner on failure.

Open Ollama, or run `ollama serve` in another terminal, then:

```sh
cd /Users/youssef_hassan/Desktop/SentinelX_AI
.venv/bin/python -m app.agents.patch --planner ollama --model qwen3.5:2b --family TLS
.venv/bin/python -m app.agents.patch --planner ollama --model qwen3.5:2b --family TLS --research live
.venv/bin/python -m app.agents.patch --research-only --research live --family SSH --cve CVE-2024-6387
```

Choose `SSH`, `FIREWALL` or `PACKAGE` to exercise other fixtures. Default invocation
without `--planner ollama` remains the deterministic offline test for compatibility.
`SENTINEL_OLLAMA_MODEL` and `SENTINEL_OLLAMA_URL` can override defaults through
exported environment variables (this CLI does not automatically load `.env`).
The default model URL is `http://127.0.0.1:11434`; live research sends public product identifiers to its public sources.
`--research live` makes public HTTPS requests. It uses NVD for exact CVE, CPE or bounded
keyword searches, OSV for an explicitly supplied package/ecosystem/version, selected
vendor advisory links from NVD, and Network guidance for TLS, SSH and nftables.
Use `--research-only --cve CVE-...` to inspect a public CVE without generating a
patch. In the synthetic patch lab, public product/CVE search terms require
`--research-only` because the fixture's finding does not assert them. The real integration must resolve CVE
IDs from the authoritative finding. Provide `--cpe-name` or
`--vendor/--product/--version` where known, and
`--ecosystem/--package-name/--version` for OSV package lookup. NVD keyword hits
are candidates; a CVE match alone does not prove the target's version is affected.
If required research is unavailable, the role returns BLOCKED with coverage gaps.
`--research optional` continues with explicit gaps. Offline fixtures use
`--research off` by default, while deployed integration should set REQUIRED for
research-dependent decisions and supply a persistent, authorized research store.
The lookup budget is five CVEs, five NVD keyword candidates, five OSV records and
twelve retained sources per run. Pagination/truncation is recorded as a coverage
gap; this is focused remediation research for a confirmed finding, not an
exhaustive vulnerability discovery engine.

For Ollama, `--thinking on` requests the model's native thinking mode; only its final
structured Draft is consumed and the reasoning trace is not persisted. In a live
check, qwen3.5:2b spent 4096 output tokens thinking and emitted no final JSON, so
the CLI defaults to `--thinking off`. The explicit research, comparison, citation,
verification and revision steps still implement a bounded decision process. The Draft
must cite retrieved `source_id` values, summarize its repair choice and alternatives,
and still pass reviewed-capability, state, Twin verification and approval controls.
Research alone cannot establish applicability, correctness or superior performance.

Each model call has a private audit artifact with hashed context and latency;
truncated, invalid or mismatched responses are rejected. CLI exit code 0 means
DONE, 1 means a non-success role outcome, and 2 means Ollama/model unavailable.
A working live model does not change the verification boundary: these are still
synthetic configuration tests, not live Linux repair acceptance.

Official API references: https://docs.ollama.com/api/chat ,
https://docs.ollama.com/capabilities/structured-outputs ,
https://docs.ollama.com/capabilities/thinking ,
https://nvd.nist.gov/developers/vulnerabilities and
https://google.github.io/osv.dev/post-v1-query/ .
