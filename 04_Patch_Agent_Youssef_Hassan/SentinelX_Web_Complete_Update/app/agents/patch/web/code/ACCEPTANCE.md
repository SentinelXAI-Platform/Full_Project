# Validation — 2026-10-23

The general source-repair mode is implemented. These results distinguish runtime correctness
from actual model repair quality; they do not demonstrate universal Web or Network remediation.

| Check | Observed result |
| --- | --- |
| Full agents/unit suite, including explicit Docker acceptance | **145 passed** in 4.12 seconds. |
| Original Network/Web code and existing agent tests | SHA-256 comparison: **27 existing files unchanged**. |
| Docker runtime acceptance with an explicit fixture planner | Original security test failed; all candidate checks passed; source-copy restoration and normal checks passed; containers removed. This validates the runner, not Qwen reasoning. |
| Live Qwen 3.5 2B, native thinking off, pagination | Generated incorrect behavior or invalid file selection; candidates were rejected. No successful automatic repair was established. |
| Live Qwen 3.5 2B, native thinking off, download path confinement | Accepted candidate passed SECURITY, FUNCTIONAL and COMPATIBILITY but failed VARIATION. A later draft was syntactically invalid. Final result **NEEDS_REVIEW**, no application. |
| Live Qwen 3.5 2B, native thinking on, pagination | One bounded attempt, context 24576 and output budget 8192: output token budget exhausted before a complete draft. Final result **NEEDS_REVIEW**, no application. |
| Live official Web research | Retrieved relevant OWASP Input Validation and File Upload guidance. No evidence of exhaustive internet search is claimed. |

Local model artifacts (private, git-ignored) are under `private-evidence/patch-web-code/`:

- Download-path run: `26ab7d86-a7b8-4bce-bc44-61315b621864`; report `6d949aeb-698c-4c40-a4c2-cb67bbbc5a28`.
- Final native-thinking run: `e003dd9d-be36-462a-ab7d-dd6a59ae0970`; report `9c8fe3b3-7454-4b0b-bd51-5e695ee32372`.

The final native-thinking run began before the completion-marker check was added; it produced
no executable candidate. The final **145-test suite** includes that check and the actual Docker
acceptance. No rejected model candidate was deployed to an original repository or Real target.

The software can accept newly generated repairs beyond the seven templates, but the tested
Qwen configuration has not demonstrated reliable autonomous repair quality. Changing model,
context or thinking settings requires new live acceptance tests; more thinking or more tokens
alone is not evidence of correctness. Another provider/model can be injected through the existing
Planner protocol. Actual Real/Twin platforms still require their authoritative context, durable
gateway and build/deploy/observe/recovery adapters. This local mode is not production deployment.
