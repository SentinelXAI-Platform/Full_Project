"""Run the explicit offline typed-configuration lab: python -m app.agents.patch."""
import argparse
import json
import os
import sys
from uuid import uuid4
import httpx
from .ollama import ollama_planner
from .contracts import ResearchQuery, PatchDecisionRequest, PatchSelection
from .research import NetworkResearcher, ResearchRegistry
from .lab import (CASES, lab_request, LabGuard, LabPlanner, LabVerifier,
                  LabApplicationGateway, LabApplicationRunner)
from .service import PatchService
from .application import PatchApplicationService
from .storage import LocalArtifactStore


def main():
    parser = argparse.ArgumentParser(description='A04 Patch: local Ollama, bounded public research and typed-config Twin lab.')
    parser.add_argument('--family', choices=tuple(CASES), default='TLS')
    parser.add_argument('--output', default='private-evidence/patch-lab')
    parser.add_argument('--planner', choices=('lab', 'ollama'), default='lab')
    parser.add_argument('--delivery', choices=('report', 'apply-twin'),
                        help='optional lab choice after proposal; apply-twin changes only a synthetic fixture')
    parser.add_argument('--model', default=os.getenv('SENTINEL_OLLAMA_MODEL', 'qwen3.5:2b'))
    parser.add_argument('--ollama-url', default=os.getenv('SENTINEL_OLLAMA_URL', 'http://127.0.0.1:11434'))
    parser.add_argument('--research', choices=('off', 'optional', 'live'), default='off',
                        help='live requires public research; optional records gaps and continues')
    parser.add_argument('--thinking', choices=('on', 'off'), default='off',
                        help='optional native Ollama thinking; qwen3.5:2b may exhaust output tokens without JSON')
    parser.add_argument('--research-only', action='store_true',
                        help='lookup public sources without generating a patch')
    parser.add_argument('--cve', action='append', default=[])
    parser.add_argument('--vendor')
    parser.add_argument('--product')
    parser.add_argument('--cpe-name')
    parser.add_argument('--version')
    parser.add_argument('--ecosystem')
    parser.add_argument('--package-name')
    parser.add_argument('--keyword', action='append', default=[])
    args = parser.parse_args()
    req = lab_request(args.family)
    if not args.research_only and (args.cve or args.vendor or args.product or args.cpe_name or args.version
                                   or args.ecosystem or args.package_name or args.keyword):
        parser.error('public product/CVE lookup in the synthetic lab requires --research-only; '
                     'actual patch identifiers must come from a confirmed finding')
    researcher = None
    if args.research != 'off':
        query = ResearchQuery(domain='NETWORK', cve_ids=tuple(args.cve), vendor=args.vendor,
            product=args.product, version=args.version, cpe_name=args.cpe_name, ecosystem=args.ecosystem,
            package_name=args.package_name, keywords=tuple(args.keyword))
        if args.research_only and args.cve:
            req = req.model_copy(update={'finding': req.finding.model_copy(update={'cve_ids': tuple(args.cve)})})
        req = req.model_copy(update={'research_query': query,
            'research_mode': 'REQUIRED' if args.research == 'live' else 'OPTIONAL',
            'max_duration_seconds': 600})
        researcher = NetworkResearcher()
    if args.research_only:
        if researcher is None:
            parser.error('--research-only requires --research live or optional')
        try:
            bundle = researcher.research(req)
        finally:
            researcher.close()
        print(bundle.model_dump_json(indent=2))
        exact_cves = {s.cve_id.upper() for s in bundle.sources if s.cve_id and s.relevance == 'IDENTIFIER_MATCH'}
        matched = ({c.upper() for c in args.cve} <= exact_cves and
                   (not args.package_name or any(s.provider == 'OSV' for s in bundle.sources)) and
                   (not (args.cpe_name or args.vendor or args.product or args.keyword) or bool(args.cve) or
                    any(s.provider == 'NVD' and s.relevance == 'SEARCH_CANDIDATE' for s in bundle.sources)))
        return 0 if bundle.sources and matched else 1
    guard = LabGuard(req)
    store = LocalArtifactStore(args.output, workspace_id=req.binding.workspace_id)
    verifier = LabVerifier(req, guard, evidence_sink=lambda payload: store.put(
        workspace_id=req.binding.workspace_id, environment_id=req.verification_environment_id,
        kind='lab_evidence', payload=payload))
    planner = LabPlanner()
    if args.planner == 'ollama':
        planner = ollama_planner(model=args.model, base_url=args.ollama_url,
            timeout=150.0, think=args.thinking == 'on', max_tokens=2048 if args.thinking == 'on' else 1024,
            audit_sink=lambda record: store.put(workspace_id=req.binding.workspace_id,
                environment_id=req.binding.environment_id, kind='model_call_audit',
                payload=record.model_dump(mode='json')))
        try:
            planner.model.check_ready()
        except (httpx.HTTPError, ValueError) as exc:
            planner.model.close()
            if researcher:
                researcher.close()
            print('Ollama unavailable. Open Ollama or run ollama serve; verify the model with ollama list.', file=sys.stderr)
            return 2
        req = req.model_copy(update={'max_duration_seconds': 600 if researcher else 300})
        guard = LabGuard(req)
        verifier.request, verifier.guard = req, guard
    try:
        report = PatchService(planner=planner, guard=guard, verifier=verifier,
            researcher=ResearchRegistry({'NETWORK': researcher}) if researcher else None,
            store=store).prepare(req)
    finally:
        if args.planner == 'ollama':
            planner.model.close()
        if researcher:
            researcher.close()
    request_ref = store.put(workspace_id=req.binding.workspace_id, environment_id=req.binding.environment_id,
        kind='patch_input', payload=req.model_dump(mode='json'))
    decision = PatchDecisionRequest.model_validate(store.get(report.decision_request_ref)['payload'])
    delivery = None
    if args.delivery:
        option = 'REPORT_ONLY' if args.delivery == 'report' else 'APPLY_TWIN'
        gateway = LabApplicationGateway(req, guard, store)
        runner = LabApplicationRunner(gateway)
        try:
            delivery_ref, outcome = PatchApplicationService(store=store, gateway=gateway,
                twin_runner=runner).decide(workspace_id=req.binding.workspace_id,
                environment_id=req.binding.environment_id,
                selection=PatchSelection(decision_request_ref=report.decision_request_ref,
                    option=option, idempotency_key=uuid4()))
            delivery = {'outcome_ref': str(delivery_ref), 'status': outcome.status,
                        'retest_required': outcome.retest_required,
                        'recommendation_ref': str(outcome.recommendation_ref) if outcome.recommendation_ref else None,
                        'synthetic_state': gateway.state}
        except (ValueError, PermissionError, RuntimeError) as exc:
            delivery = {'status': 'REJECTED', 'reason': str(exc)}
    print(json.dumps({'mode': 'OLLAMA_WITH_TYPED_CONFIG_LAB' if args.planner == 'ollama' else 'OFFLINE_TYPED_CONFIG_LAB',
        'model': args.model if args.planner == 'ollama' else None, 'family': args.family,
        'status': report.patch_result.status, 'reason': report.patch_result.reason, 'request_ref': str(request_ref),
        'result_ref': str(report.result_ref), 'decision_request_ref': str(report.decision_request_ref),
        'decision_question': decision.question, 'decision_options': decision.options,
        'delivery': delivery, 'artifact_directory': str(store.root),
        'research_sources': [s.url for s in report.patch_result.research.sources] if report.patch_result.research else [],
        'coverage_gaps': report.patch_result.coverage_gaps,
        'rollback_verified': verifier.rollback_verified,
        'limitations': 'Verification uses typed configuration fixtures; no Linux service, TLS handshake or network test was executed.'}, indent=2))
    return 0 if report.patch_result.status == 'DONE' and (not delivery or delivery['status'] in ('REPORT_READY', 'APPLIED')) else 1

if __name__ == '__main__':
    raise SystemExit(main())
