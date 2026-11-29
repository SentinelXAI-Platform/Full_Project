"""Standalone Web lab. Existing `python -m app.agents.patch` remains Network-compatible."""
import argparse
import json
import os
import sys
from uuid import uuid4
import httpx

from ..contracts import ResearchQuery, PatchSelection
from ..ollama import ollama_planner
from ..research import ResearchRegistry
from ..storage import LocalArtifactStore
from .research import WebResearcher
from .service import WebPatchService, WebPatchApplicationService
from .twin import (FAMILIES, web_lab_request, WebLabGuard, WebLabPlanner, WebTwinVerifier,
                   WebTwinGateway, WebTwinRunner)


def main(argv=None):
    parser = argparse.ArgumentParser(description='A04 Web extension: reviewed source repairs and isolated ASGI HTTP verification.')
    parser.add_argument('--family', choices=FAMILIES, default='WEB_ACCESS_CONTROL')
    parser.add_argument('--planner', choices=('lab', 'ollama'), default='lab')
    parser.add_argument('--model', default=os.getenv('SENTINEL_OLLAMA_MODEL', 'qwen3.5:2b'))
    parser.add_argument('--ollama-url', default=os.getenv('SENTINEL_OLLAMA_URL', 'http://127.0.0.1:11434'))
    parser.add_argument('--thinking', choices=('on', 'off'), default='off')
    parser.add_argument('--max-output-tokens', type=int, default=None)
    parser.add_argument('--model-timeout', type=float, default=150)
    parser.add_argument('--research', choices=('off', 'optional', 'live'), default='off')
    parser.add_argument('--research-only', action='store_true')
    parser.add_argument('--cve', action='append', default=[])
    parser.add_argument('--vendor')
    parser.add_argument('--product')
    parser.add_argument('--version')
    parser.add_argument('--cpe-name')
    parser.add_argument('--ecosystem')
    parser.add_argument('--package-name')
    parser.add_argument('--keyword', action='append', default=[])
    parser.add_argument('--delivery', choices=('report', 'apply-twin'))
    parser.add_argument('--output', default='private-evidence/patch-web-lab')
    args = parser.parse_args(argv)
    if not 1 <= args.model_timeout <= 900 or (args.max_output_tokens is not None and not 256 <= args.max_output_tokens <= 16384):
        parser.error('model timeout must be 1..900 seconds and output tokens 256..16384')
    if not args.research_only and (args.cve or args.vendor or args.product or args.version or
            args.cpe_name or args.ecosystem or args.package_name or args.keyword):
        parser.error('public identifiers in the fixture require --research-only; patch identifiers must come from an accepted finding')
    request = web_lab_request(args.family)
    patch = request.patch
    researcher = WebResearcher() if args.research != 'off' else None
    if researcher:
        query = ResearchQuery(domain='WEB', cve_ids=tuple(args.cve), vendor=args.vendor, product=args.product,
            version=args.version, cpe_name=args.cpe_name, ecosystem=args.ecosystem,
            package_name=args.package_name, keywords=tuple(args.keyword))
        if args.research_only and args.cve:
            patch = patch.model_copy(update={'finding': patch.finding.model_copy(update={'cve_ids': tuple(args.cve)})})
        patch = patch.model_copy(update={'research_query': query,
            'research_mode': 'REQUIRED' if args.research == 'live' else 'OPTIONAL'})
    if args.research_only:
        if researcher is None:
            parser.error('--research-only requires --research live or optional')
        try:
            bundle = researcher.research(patch)
            print(bundle.model_dump_json(indent=2))
            exact = {s.cve_id.upper() for s in bundle.sources if s.cve_id and s.relevance == 'IDENTIFIER_MATCH'}
            matched = set(c.upper() for c in args.cve) <= exact
            matched = matched and (not args.package_name or any(s.provider == 'OSV' for s in bundle.sources))
            if (args.vendor or args.product or args.cpe_name or args.keyword) and not args.cve:
                matched = matched and any(s.provider == 'NVD' and s.relevance == 'SEARCH_CANDIDATE' for s in bundle.sources)
            return 0 if bundle.sources and matched else 1
        finally:
            researcher.close()
    patch = patch.model_copy(update={'max_duration_seconds': max(600 if researcher else 300, int(args.model_timeout) + 30)})
    request = request.model_copy(update={'patch': patch})
    guard = WebLabGuard(request)
    store = LocalArtifactStore(args.output, workspace_id=patch.binding.workspace_id)
    verifier = WebTwinVerifier(request, guard, evidence_sink=lambda payload: store.put(
        workspace_id=patch.binding.workspace_id, environment_id=patch.verification_environment_id,
        kind='web_http_evidence', payload=payload))
    planner = WebLabPlanner()
    try:
        if args.planner == 'ollama':
            planner = ollama_planner(model=args.model, base_url=args.ollama_url, think=args.thinking == 'on',
                timeout=args.model_timeout, max_tokens=args.max_output_tokens or (2048 if args.thinking == 'on' else 1024),
                audit_sink=lambda record: store.put(workspace_id=patch.binding.workspace_id,
                    environment_id=patch.binding.environment_id, kind='model_call_audit', payload=record.model_dump(mode='json')))
            try:
                planner.model.check_ready()
            except (httpx.HTTPError, ValueError):
                print('Ollama unavailable or model missing. Open Ollama; run ollama list.', file=sys.stderr)
                return 2
        report = WebPatchService(planner=planner, guard=guard, store=store, verifier=verifier,
            researcher=ResearchRegistry({'WEB': researcher}) if researcher else None).prepare(request)
    finally:
        if args.planner == 'ollama' and hasattr(planner, 'model'):
            planner.model.close()
        if researcher:
            researcher.close()
    core = report.core
    decision = store.get(core.decision_request_ref)['payload']
    delivery = None
    if args.delivery:
        gateway = WebTwinGateway(request, guard, store)
        runner = WebTwinRunner(gateway)
        try:
            ref, outcome = WebPatchApplicationService(request=request, web_context_ref=report.web_context_ref,
                guard=guard, store=store,
                gateway=gateway, twin_runner=runner).decide(selection=PatchSelection(
                    decision_request_ref=core.decision_request_ref,
                    option='REPORT_ONLY' if args.delivery == 'report' else 'APPLY_TWIN', idempotency_key=uuid4()))
            delivery = {'outcome_ref': str(ref), 'status': outcome.status,
                'recommendation_ref': str(outcome.recommendation_ref) if outcome.recommendation_ref else None,
                'retest_required': outcome.retest_required, 'runner_executions': runner.executions}
        except (PermissionError, ValueError, RuntimeError) as exc:
            delivery = {'status': 'REJECTED', 'reason': str(exc)}
    report_ref = store.put(workspace_id=patch.binding.workspace_id, environment_id=patch.binding.environment_id,
        kind='web_execution_report', payload=report.model_dump(mode='json'))
    print(json.dumps({'mode': 'OLLAMA_WITH_WEB_ASGI_LAB' if args.planner == 'ollama' else 'OFFLINE_WEB_ASGI_LAB',
        'domain': 'WEB', 'family': args.family, 'model': args.model if args.planner == 'ollama' else None,
        'status': core.patch_result.status, 'reason': core.patch_result.reason,
        'result_ref': str(core.result_ref), 'web_report_ref': str(report_ref),
        'web_proposal_refs': [str(r) for r in report.web_proposal_refs],
        'decision_request_ref': str(core.decision_request_ref), 'decision_options': decision['options'],
        'delivery': delivery, 'artifact_directory': str(store.root),
        'research_sources': [s.url for s in core.patch_result.research.sources] if core.patch_result.research else [],
        'coverage_gaps': core.patch_result.coverage_gaps, 'rollback_verified': verifier.rollback_verified,
        'limitations': 'Isolated in-process ASGI HTTP lab using reviewed source templates; no production deployment, browser engine or external network target was tested.'}, indent=2))
    return 0 if core.patch_result.status == 'DONE' and (not delivery or delivery['status'] in ('REPORT_READY', 'APPLIED')) else 1


if __name__ == '__main__':
    raise SystemExit(main())
