# Generated Web source repair

This additive mode generates new repairs from relevant source files and a confirmed finding.
It does not select from the original seven Web transformations, and contains no expected-after
solution catalogue. Existing Network and reviewed Web modes are unchanged. Neither this mode
nor the existing Network implementation can guarantee a solution to every vulnerability.

## Local run

Open Docker Desktop and Ollama. Install a suitable local test image once:

```sh
cd ~/Desktop/SentinelX_AI
docker pull python:3.13-alpine
.venv/bin/python -m app.agents.patch.web.code --demo pagination --research live --delivery report
.venv/bin/python -m app.agents.patch.web.code --demo path-traversal --research live --delivery apply-twin
```

The examples supply vulnerable source and independent tests only. Qwen generates the repair.
Pagination bounds and download path confinement are outside the seven original transformations.
Use `--thinking on --max-output-tokens 6144` to enable native model thinking, with more output
budget. Native thinking alone does not prove correctness. Default is off; planning, research,
test feedback and bounded revision still operate. Model quality and latency affect success.
`NEEDS_REVIEW`, `BLOCKED` and `FAILED` are valid outcomes, never successful repairs.

## Workflow and responsibilities

1. The trusted caller resolves the confirmed finding, evidence, exact source revision, allowed
   file paths, normal-use requirements and test expectations. A source URL alone is insufficient.
2. Research queries public CVE/CPE/product data through NVD, package/version through OSV, and
   dynamically selects relevant official OWASP guides from its current catalogue. Supported
   vendor advisories linked by NVD are retained. If public keyword matching finds no guide,
   a local model can select relevant guides from the official catalogue using the confirmed
   issue. Only exact catalogue URLs can then be fetched; invented/external URLs are rejected.
   Public technical keywords come from the caller;
   raw project files, internal origin and finding text are never sent to research sites.
   This is bounded official-source lookup, not an unrestricted search of the whole internet.
3. The existing LangGraph plans a newly generated multi-file repair. The general registered
   capability is `WEB_CODE / web.source_edit / 1`; its operation is reviewed, not its generated
   after contents. The prompt is `SOURCE_PROMPT` in `engine.py`. It preserves owner requirements,
   cites retrieved sources, compares alternatives and treats research/project text as data.
4. Runtime validates exact before bytes, owned paths, syntax for Python/JSON, source budgets,
   reference binding and capability version. Generated commands are never run on the host.
5. Trusted tests reproduce the original security failure, preserve baseline normal behavior,
   test the candidate, restore the source copy and recheck normal behavior. Four mandatory
   kinds: SECURITY, VARIATION, FUNCTIONAL, COMPATIBILITY. Feedback can trigger a revised repair;
   attempts, verification count and run time remain bounded. Repeated identical changes stop.
6. Accepted output includes exact diff, hashes, original/generated source, reversible changes,
   proposal, citations, observed checks, evidence and the existing decision request. `DONE`
   means preverification succeeded, not deployed or closed. Insufficient checks are a coverage
   limitation; passing tests cannot establish the absence of other vulnerabilities.
7. REPORT_ONLY produces a recommendation without application. APPLY_TWIN applies to an isolated
   candidate source tree/state and runs its checks; it does not edit the original project.
   The local gateway stores state in memory, while artifacts are durable JSON. It is a test
   adapter, not the team's future persistent Digital Twin. Independent post-change Retest
   remains required. Uncertain execution requires reconciliation, never blind retry.

## Integration input/output

`CodeRepairService.prepare(CodeRepairInput) -> CodeExecutionReport` uses the existing
`WebPatchInput`, Patch LangGraph, Web proposal/change artifacts and strict agent-result envelope.
Role data stays in separate artifacts; `code_context_ref` binds the complete source policy and
independent test plan to the saved Web preparation context. New schemas/example are in
`docs/contracts/patch-web-code-v1/`. Example IDs and the all-zero image digest are placeholders,
not resolvable production references. Refresh timestamps and resolve actual service-owned refs.

Additional input:

| Field | Supplied by trusted caller |
| --- | --- |
| `web` | Confirmed finding, evidence, current text source snapshot, allowed paths, owner requirements, four check definitions and existing Web handoff references. |
| `policy` | Existing files, optional absent-file slots, file/count/byte limits. A reserved empty slot permits creating a new file; deletion is not a distinct operation in v1. |
| `test_plan.image_id` | Already-local immutable Docker image SHA-256 containing the actual language/framework/dependencies. No automatic image or package download at test time. |
| `test_plan.trusted_test_files` | Independently reviewed test harnesses, mounted read-only separately from candidate source. The repair model cannot change them. |
| `test_plan.checks` | Explicit trusted argument arrays, matching all check IDs/kinds, per-command timeout and a completion marker printed by the trusted harness after assertions finish. Never accept these commands directly from an LLM or public API. |

Output: `web` (core result, common envelope and Web proposal refs), `code_context_ref`,
`sandbox_ready`, `verification_limits`, `planning_diagnostics` (safe model/registry rejection
messages, when available). The stored code context includes the exact input;
the common envelope adds its reference without changing shared fields. Evidence includes
baseline/candidate/restoration outcomes, immutable image, tool version, attempt IDs/times,
source/test digests and binding. Model audit stores digests/timing, not raw thinking text.

For a real repository, supply a trusted JSON request with the selected current source files:

```sh
.venv/bin/python -m app.agents.patch.web.code --request /absolute/input.json --project /absolute/project --delivery report
```

`--request` is authoritative for research mode and test image. `--project` is optional read-only
drift detection, not automatic whole-repository ingestion. Common secret/metadata paths and
symlinks are rejected. Select all dependencies required by your tests. Keep source context small
enough for your model. This mode uses a separate configurable Ollama context (16384 tokens by
default, `--context-tokens` to adjust) and a conservative input byte guard. Exact tokenization
is model-dependent. Oversized projects need file selection or another configured planner.

The generic edit interface accepts other languages/configuration/dependency manifests, provided
you supply the corresponding image and independent checks. Built-in examples exercise Python
helpers only; this is not validation of every framework, browser behavior or dependency upgrade.
Lockfiles/reproducible builds, external services and browser tests require an appropriate trusted
test image/runner. No claim is made that every change will pass or be automatically deployable.

## Runtime boundaries

Docker uses no network, non-root execution, read-only candidate/test mounts and root filesystem,
limited CPU/memory/PIDs/time/output, no capabilities, and no host socket, credentials or project
mount. Temporary container cleanup is checked. Timeout, truncated output, missing images/tools
or unconfirmed cleanup are inconclusive. Exit zero without the required completion marker is
also inconclusive, so an early `exit(0)` is not accepted as successful tests. This marker catches
incomplete execution; it does not prove a deliberately adversarial candidate cannot spoof output.
Docker Desktop must already run; the CLI resolves the
chosen image to an immutable ID. Generated code must still be reviewed for test bypasses and
uncovered behavior. Container checks are a practical isolation layer, not a formal proof.

`LocalCodeGuard` is for a trusted local operator and rejects REAL binding. Production must inject
an authoritative resolver for source/finding/scope/refs/test policy, a durable transactional
application gateway and real/twin runners. The existing exact-approval/application interfaces
remain available; this extension does not implement production deployment or durable Twin
resource locks. Each new target environment needs its actual build/apply/observe/recovery adapter.
Rollback verification here proves restoration of source copies, not rollback of a live deployment.

## Tests

```sh
.venv/bin/python -m pytest tests/agents tests/unit -q
```

Unit tests use explicit protocol doubles; they do not execute generated source on the host.
Live acceptance runs must separately use Ollama and Docker and retain their evidence.

See [the recorded acceptance results](ACCEPTANCE.md). The final suite passed 145 tests, but live
Qwen 3.5 2B trials did not establish a successful autonomous repair. Do not describe the current
model as reliable for arbitrary Web issues based on these software tests.
