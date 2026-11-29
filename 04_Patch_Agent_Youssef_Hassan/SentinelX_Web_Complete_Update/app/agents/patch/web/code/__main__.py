"""Local operator entry point for generated Web code repair."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4
import httpx

from ...contracts import PatchSelection
from ...storage import LocalArtifactStore
from .contracts import CodeRepairInput
from .demo import demo_request
from .engine import CodeRepairService, CodeApplicationService
from .research import GeneralWebResearcher, ModelGuideSelector
from .sandbox import DockerSandbox
from .source import LocalCodeGuard
from .model import source_ollama_planner


def main(argv=None):
    parser = argparse.ArgumentParser(description='Generate new Web source fixes, research and independently test in Docker.')
    parser.add_argument('--request', type=Path, help='Trusted operator CodeRepairInput JSON; production must resolve refs authoritatively.')
    parser.add_argument('--project', type=Path, help='Optional read-only project root matching the accepted snapshot.')
    parser.add_argument('--demo', choices=('pagination', 'path-traversal'), default='pagination')
    parser.add_argument('--image', default='python:3.13-alpine', help='Already-local test image, resolved to immutable ID; no implicit pull.')
    parser.add_argument('--model', default=os.getenv('SENTINEL_OLLAMA_MODEL', 'qwen3.5:2b'))
    parser.add_argument('--ollama-url', default=os.getenv('SENTINEL_OLLAMA_URL', 'http://127.0.0.1:11434'))
    parser.add_argument('--thinking', choices=('on', 'off'), default='off')
    parser.add_argument('--max-output-tokens', type=int, default=4096)
    parser.add_argument('--context-tokens', type=int, default=16384)
    parser.add_argument('--model-timeout', type=float, default=180)
    parser.add_argument('--research', choices=('live', 'optional', 'off'), default='live')
    parser.add_argument('--delivery', choices=('report', 'apply-twin'), default='report')
    parser.add_argument('--output', default='private-evidence/patch-web-code')
    args = parser.parse_args(argv)
    if not 256 <= args.max_output_tokens <= 16384 or not 1 <= args.model_timeout <= 900:
        parser.error('output tokens must be 256..16384; timeout 1..900 seconds')
    if not 8192 <= args.context_tokens <= 65536 or args.max_output_tokens >= args.context_tokens:
        parser.error('context tokens must be 8192..65536 and exceed output budget')
    if args.project and not args.request:
        parser.error('--project requires --request')
    sandbox = DockerSandbox()
    if args.request:
        request = CodeRepairInput.model_validate_json(args.request.read_text())
    else:
        try:
            image = subprocess.run([sandbox.docker, 'image', 'inspect', args.image, '--format', '{{.Id}}'],
                capture_output=True, text=True, check=True, timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            print('Open Docker Desktop and install the chosen test image first.', file=sys.stderr)
            return 2
        request = demo_request(image, args.demo,
            {'live': 'REQUIRED', 'optional': 'OPTIONAL', 'off': 'OFF'}[args.research])
    patch = request.web.patch
    guard = LocalCodeGuard(request, args.project)
    guard.check(request)
    store = LocalArtifactStore(args.output, workspace_id=patch.binding.workspace_id)
    researcher = None
    planner = source_ollama_planner(model=args.model, base_url=args.ollama_url, context_tokens=args.context_tokens,
        think=args.thinking == 'on', timeout=args.model_timeout, max_tokens=args.max_output_tokens,
        audit_sink=lambda r: store.put(workspace_id=patch.binding.workspace_id,
            environment_id=patch.binding.environment_id, kind='model_call_audit', payload=r.model_dump(mode='json')))
    if patch.research_mode != 'OFF':
        researcher = GeneralWebResearcher(selector=ModelGuideSelector(planner))
    try:
        try:
            planner.model.check_ready()
        except (httpx.HTTPError, ValueError):
            print('Ollama unavailable or selected model missing.', file=sys.stderr)
            return 2
        service = CodeRepairService(planner=planner, guard=guard, store=store,
            sandbox=sandbox, researcher=researcher)
        report = service.prepare(request)
    finally:
        planner.model.close()
        if researcher: researcher.close()
    core = report.web.core
    report_ref = store.put(workspace_id=patch.binding.workspace_id, environment_id=patch.binding.environment_id,
        kind='code_execution_report', payload=report.model_dump(mode='json'))
    delivery = None
    decision = store.get(core.decision_request_ref)['payload']
    option = 'REPORT_ONLY' if args.delivery == 'report' else 'APPLY_TWIN'
    if option in decision['options']:
        app = CodeApplicationService(request=request, report=report, guard=guard, store=store, sandbox=sandbox)
        ref, outcome = app.decide(selection=PatchSelection(decision_request_ref=core.decision_request_ref,
            option=option, idempotency_key=uuid4()))
        delivery = {'status': outcome.status, 'outcome_ref': str(ref), 'retest_required': outcome.retest_required}
    result = core.patch_result
    print(json.dumps({'mode': 'GENERATED_WEB_SOURCE_WITH_DOCKER', 'model': args.model,
        'status': result.status, 'reason': result.reason, 'candidate_count': len(result.proposals),
        'verification': [{str(k): v for k, v in f.results.items()} for f in result.verification_results],
        'sandbox_ready': report.sandbox_ready, 'rollback_verified': service.last_verifier.rollback_verified,
        'decision_question': decision['question'], 'decision_options': decision['options'], 'delivery': delivery,
        'research_sources': [s.url for s in result.research.sources] if result.research else [],
        'coverage_gaps': result.coverage_gaps, 'report_ref': str(report_ref),
        'planning_diagnostics': report.planning_diagnostics,
        'code_context_ref': str(report.code_context_ref),
        'web_proposal_refs': [str(ref) for ref in report.web.web_proposal_refs],
        'artifact_directory': str(store.root), 'limitations': report.verification_limits,
        'project_files_modified': False}, indent=2))
    return 0 if result.status == 'DONE' and (delivery is None or delivery['status'] in ('REPORT_READY', 'APPLIED')) else 1


if __name__ == '__main__':
    raise SystemExit(main())
