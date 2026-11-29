# Web Patch extension validation

Validated on 23 October 2026 with the existing project virtual environment.

## Compatibility

- Baseline: 82 existing Agent + Unit tests passed before the extension.
- Final: `python -m pytest tests/agents tests/unit -q` -> **124 passed**.
- The 42 added tests cover Web HTTP/source behavior, research, contracts,
  application state, standalone CLI and mocked native Ollama handoff.
- All 17 pre-existing Patch source/test files recorded before work have identical
  SHA-256 hashes after work. See `network-compatibility.json`.
- The old Network CLI (`--family TLS --delivery report`) still returns DONE,
  REPORT_READY, rollback_verified=true and unchanged fixture configuration.
- Existing Network schemas and shared `agentic-v1` were not edited.

## Web acceptance

All seven supported families were checked with independent in-process ASGI HTTP
requests. Tests demonstrate the original controlled weakness, apply the reviewed
source/config change, check security/variations plus legitimate flows, execute
inverse changes and confirm source restoration. The application path records
observed source state and HTTP evidence and still requests independent Retest.

Tests also cover unreviewed code rejection, semantically equivalent formatting
materialization, invalid paths/origins/build/refs, insufficient Twin fidelity,
role-context changes, revoked authorization, missing apply stage, guidance-only
fallback, failed-check feedback/replanning, state drift, application-intent mismatch,
same-key replay and blocking new-key retries after an unknown write. Real Web
application requires an exact approval and a separately registered target runner.

Eight exported Web schemas and seven synthetic JSON example sets validate. Each
example contains its generated output artifact records for producer/consumer checks.

## Live external checks

- All seven fixed OWASP guide URLs were fetched through WebResearcher; seven
  WEB_GUIDE records, no fetch gaps. This checks source retrieval, not whole-Web coverage.
- Local Ollama `qwen3.5:2b` + live OWASP research, WEB_ACCESS_CONTROL -> DONE,
  four PASS checks, rollback verified, REPORT_READY and no application dispatch.
- Local Ollama `qwen3.5:2b` + live OWASP research, WEB_SQLI -> DONE, four PASS
  checks, rollback verified, APPLIED to the isolated fixture once, retest_required=true.
- The model's omission of final LF bytes initially caused safe rejection. The Web
  adapter now compares AST/JSON semantics for a reviewed transformation and
  materializes its exact registered bytes. Extra executable logic remains rejected.

The two successful live synthetic runs are retained under:

`private-evidence/patch-web-lab/c75fbecd-123d-4d57-8105-4f0187ff63da/`

`private-evidence/patch-web-lab/e9ff561b-b3b5-409d-9121-657e9c99833c/`

## Limits of this evidence

This is an isolated HTTP application lab, not a browser/TLS test, repository
deployment, universal code-repair engine or production Digital Twin. Real-target
authorization/approvals, durable locks/claims, deployment/recovery adapters and
independent post-change Retest remain surrounding-system integration dependencies,
as for the existing Network implementation. Native thinking-on performance was
not accepted or benchmarked by these tests. Database-dependent integration tests
for unrelated platform services were not part of this change's acceptance run.
