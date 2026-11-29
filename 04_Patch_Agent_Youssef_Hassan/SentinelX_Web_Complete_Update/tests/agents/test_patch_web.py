"""Web extension acceptance; executes isolated HTTP behavior and preserves core contracts."""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from jsonschema import Draft202012Validator

from app.agents.patch.contracts import Draft, PatchSelection
from app.agents.patch.ollama import OllamaModel
from app.agents.patch.planner import StructuredModelPlanner
from app.agents.patch.storage import LocalArtifactStore
from app.agents.patch.web import WebPatchInput, WebPatchService, WebPatchApplicationService, ResolvedWebContextGuard
from app.agents.patch.web.capabilities import REPAIRS, WebCapabilityRegistry
from app.agents.patch.web.twin import (FAMILIES, web_lab_request, WebLabGuard, WebLabPlanner,
    WebTwinVerifier, WebTwinGateway, WebTwinRunner, build_web_app, exercise_web_app)


def prepared(tmp_path, family='WEB_ACCESS_CONTROL', *, planner=None, request=None, guard=None, researcher=None):
    request = request or web_lab_request(family)
    guard = guard or WebLabGuard(request)
    patch = request.patch
    store = LocalArtifactStore(tmp_path, workspace_id=patch.binding.workspace_id)
    verifier = WebTwinVerifier(request, guard, evidence_sink=lambda payload: store.put(
        workspace_id=patch.binding.workspace_id, environment_id=patch.verification_environment_id,
        kind='web_http_evidence', payload=payload))
    report = WebPatchService(planner=planner or WebLabPlanner(), guard=guard,
        store=store, verifier=verifier, researcher=researcher).prepare(request)
    return request, guard, store, verifier, report


def application(request, guard, store, report, *, runner_type=WebTwinRunner):
    gateway = WebTwinGateway(request, guard, store)
    runner = runner_type(gateway)
    service = WebPatchApplicationService(request=request, web_context_ref=report.web_context_ref,
        guard=guard, store=store, gateway=gateway, twin_runner=runner)
    return gateway, runner, service


def choice(report, option='APPLY_TWIN', key=None, approval=None):
    return PatchSelection(decision_request_ref=report.core.decision_request_ref,
        option=option, idempotency_key=key or uuid4(), approval_ref=approval)


@pytest.mark.parametrize('family', FAMILIES)
def test_web_source_repairs_http_controls_rollback_and_pdf_mapping(tmp_path, family):
    request, guard, store, verifier, report = prepared(tmp_path, family)
    result = report.core.patch_result
    assert result.status == 'DONE' and verifier.rollback_verified and verifier.executions == 1
    assert verifier.state == request.patch.snapshot.values
    assert set(result.verification_results[0].results.values()) == {'PASS'}
    evidence = store.get(result.verification_results[0].evidence_refs[0])
    assert evidence['environment_id'] == str(request.patch.verification_environment_id)
    assert evidence['payload']['baseline']['SECURITY'] is False
    assert evidence['payload']['after_http'] and evidence['payload']['controls_passed']
    proposal = store.get(report.web_proposal_refs[0])['payload']
    assert proposal['finding_refs'] == [str(request.confirmed_finding_ref)]
    assert proposal['build_revision'] == request.web_context.build_revision
    exact = store.get(proposal['exact_change_ref'])['payload']
    assert len(exact['files']) == 1 and '--- a/' in exact['files'][0]['unified_diff']
    assert proposal['verification_result_refs']
    schema = json.loads(Path('docs/contracts/agentic-v1/agent-result.schema.json').read_text())
    Draft202012Validator(schema).validate(report.core.agent_result)
    assert report.core.agent_result['proposed_actions'] == []
    assert str(report.web_context_ref) in report.core.agent_result['artifact_refs']


@pytest.mark.parametrize('family', FAMILIES)
def test_web_application_changes_http_behavior_once(tmp_path, family):
    request, guard, store, _, report = prepared(tmp_path, family)
    gateway, runner, service = application(request, guard, store, report)
    selection = choice(report)
    first = service.decide(selection=selection)
    assert first == service.decide(selection=selection)
    assert first[1].status == 'APPLIED' and first[1].retest_required and runner.executions == 1
    assert gateway.state != request.patch.snapshot.values
    checks, controls, _ = exercise_web_app(gateway.state, family)
    assert controls and all(checks.values())
    assert set(k for k in gateway.state if gateway.state[k] != request.patch.snapshot.values[k]) == set(request.patch.snapshot.owned_fields)


def test_report_only_persists_recommendation_without_dispatch(tmp_path):
    request, guard, store, _, report = prepared(tmp_path)
    gateway, runner, service = application(request, guard, store, report)
    _, outcome = service.decide(selection=choice(report, 'REPORT_ONLY'))
    assert outcome.status == 'REPORT_READY' and outcome.recommendation_ref
    assert store.get(outcome.recommendation_ref)['payload']['recommended_changes']
    assert runner.executions == 0 and gateway.state == request.patch.snapshot.values


@pytest.mark.parametrize('mutation', ['domain', 'origin', 'path', 'build', 'references', 'roles'])
def test_web_contract_rejects_ambiguous_or_mismatched_context(mutation):
    data = web_lab_request().model_dump(mode='json')
    if mutation == 'domain': data['patch']['research_query']['domain'] = 'NETWORK'
    elif mutation == 'origin': data['web_context']['origin'] = 'https://secret@example.test/path'
    elif mutation == 'path': data['web_context']['allowed_change_paths'] = ['../outside.py']
    elif mutation == 'build': data['web_context']['build_revision'] = 'another-build'
    elif mutation == 'references': data['confirmed_finding_ref'] = str(uuid4())
    else: data['web_context']['roles'] = ['alice']
    with pytest.raises(ValueError): WebPatchInput.model_validate(data)


def test_missing_fidelity_blocks_application_without_http_verification(tmp_path):
    request = web_lab_request()
    request = request.model_copy(update={'web_context': request.web_context.model_copy(update={'twin_properties': ()})})
    request, guard, store, verifier, report = prepared(tmp_path, request=request)
    assert report.core.patch_result.status == 'BLOCKED' and verifier.executions == 0
    assert store.get(report.core.decision_request_ref)['payload']['options'] == ['REPORT_ONLY']
    _, _, service = application(request, guard, store, report)
    with pytest.raises(PermissionError): service.decide(selection=choice(report))


def test_unreviewed_model_code_is_rejected_then_valid_repair_is_accepted(tmp_path):
    class Planner(WebLabPlanner):
        calls = 0
        def propose(self, **kwargs):
            draft = super().propose(**kwargs)
            self.calls += 1
            if self.calls == 1:
                malicious = draft.changes[0].model_copy(update={'after': 'raise RuntimeError("unreviewed")\n'})
                return draft.model_copy(update={'changes': (malicious,)})
            return draft
    planner = Planner()
    _, _, _, verifier, report = prepared(tmp_path, planner=planner)
    assert report.core.patch_result.status == 'DONE' and planner.calls == 2 and verifier.executions == 1
    with pytest.raises(ValueError, match='unreviewed'):
        state = deepcopy(web_lab_request().patch.snapshot.values)
        state['src/access.py'] = 'raise RuntimeError("unreviewed")\n'
        build_web_app(state)


def test_missing_final_newline_uses_exact_registered_bytes_not_model_code(tmp_path):
    class Planner(WebLabPlanner):
        def propose(self, **kwargs):
            draft = super().propose(**kwargs)
            change = draft.changes[0]
            return draft.model_copy(update={'changes': (change.model_copy(update={
                'before': change.before.rstrip('\n'), 'after': change.after.rstrip('\n')}),)})
    request, _, _, _, report = prepared(tmp_path, planner=Planner())
    assert report.core.patch_result.status == 'DONE'
    actual = report.core.patch_result.proposals[-1].draft.changes[0]
    assert actual.before == request.patch.snapshot.values[actual.field]
    assert actual.after == REPAIRS[0].after


def test_equivalent_syntax_canonicalized_but_extra_code_and_duplicate_config_rejected():
    registry = WebCapabilityRegistry()
    request = web_lab_request()
    draft = WebLabPlanner().propose(system='', context={'request': request.patch.model_dump(mode='json')}, schema={})
    change = draft.changes[0].model_copy(update={'after': "def can_read(actor, owner):\n  return (actor == owner) or (actor == 'admin')\n"})
    canonical = registry.materialize_draft(request, draft.model_copy(update={'changes': (change,)}))
    assert canonical.changes[0].after == REPAIRS[0].after
    malicious = change.model_copy(update={'after': change.after + '\nprint("extra effect")\n'})
    with pytest.raises(ValueError):
        registry.materialize_draft(request, draft.model_copy(update={'changes': (malicious,)}))
    cookie = web_lab_request('WEB_COOKIE')
    draft = WebLabPlanner().propose(system='', context={'request': cookie.patch.model_dump(mode='json')}, schema={})
    duplicate = draft.changes[0].model_copy(update={'after': '{"secure": false, "secure": true, "httponly": true, "samesite": "lax"}'})
    with pytest.raises(ValueError):
        registry.materialize_draft(cookie, draft.model_copy(update={'changes': (duplicate,)}))


def test_unsupported_case_is_guidance_only_not_automatic_apply(tmp_path):
    class Planner:
        def propose(self, **kwargs):
            return Draft(family='GUIDANCE_ONLY', rationale='No reviewed repair applies to the unsupported framework.',
                         guidance=('Ask the owner for a reviewed framework-specific capability.',))
    _, _, store, verifier, report = prepared(tmp_path, planner=Planner())
    assert report.core.patch_result.status == 'NEEDS_REVIEW' and verifier.executions == 0
    assert store.get(report.core.decision_request_ref)['payload']['options'] == ['REPORT_ONLY']


def test_failed_web_check_reaches_replanning_and_cannot_be_offered_for_apply(tmp_path):
    request = web_lab_request()
    guard = WebLabGuard(request)
    store = LocalArtifactStore(tmp_path, workspace_id=request.patch.binding.workspace_id)
    class Planner(WebLabPlanner):
        feedback_seen = False
        def propose(self, **kwargs):
            if kwargs['context'].get('verification_feedback'):
                self.feedback_seen = True
                return Draft(family='GUIDANCE_ONLY', rationale='Independent compatibility check failed; no reviewed alternative is available.',
                    guidance=('Ask the service owner to review a compatible repair.',))
            return super().propose(**kwargs)
    class FailingVerifier(WebTwinVerifier):
        def verify(self, proposal):
            fb = super().verify(proposal)
            checks = dict(fb.results)
            check = next(c.check_id for c in proposal.checks if c.kind == 'COMPATIBILITY')
            checks[check] = 'FAIL'
            return fb.model_copy(update={'results': checks})
    planner = Planner()
    verifier = FailingVerifier(request, guard, evidence_sink=lambda payload: store.put(
        workspace_id=request.patch.binding.workspace_id, environment_id=request.patch.verification_environment_id,
        kind='web_http_evidence', payload=payload))
    report = WebPatchService(planner=planner, guard=guard, store=store, verifier=verifier).prepare(request)
    assert planner.feedback_seen and report.core.patch_result.status == 'NEEDS_REVIEW'
    assert len(report.core.patch_result.proposals) == 2
    assert store.get(report.core.decision_request_ref)['payload']['options'] == ['REPORT_ONLY']


def test_context_rechecked_after_model_call_and_before_apply(tmp_path):
    request = web_lab_request()
    guard = WebLabGuard(request)
    class RevokingPlanner(WebLabPlanner):
        def propose(self, **kwargs):
            draft = super().propose(**kwargs)
            guard.revoked = True
            return draft
    _, _, _, verifier, report = prepared(tmp_path, request=request, guard=guard, planner=RevokingPlanner())
    assert report.core.patch_result.status == 'BLOCKED' and verifier.executions == 0


def test_changed_role_context_cannot_reuse_earlier_decision(tmp_path):
    request, guard, store, _, report = prepared(tmp_path)
    changed = request.model_copy(update={'web_context': request.web_context.model_copy(update={'trust_boundary': 'changed'})})
    changed_guard = WebLabGuard(changed)
    service = WebPatchApplicationService(request=changed, web_context_ref=report.web_context_ref,
        guard=changed_guard, store=store, gateway=WebTwinGateway(changed, changed_guard, store))
    with pytest.raises(PermissionError, match='changed since preparation'):
        service.decide(selection=choice(report, 'REPORT_ONLY'))
    with pytest.raises(PermissionError): ResolvedWebContextGuard(lambda binding: changed).check(request)


def test_unknown_effect_prevents_same_or_new_key_redispatch(tmp_path):
    request, guard, store, _, report = prepared(tmp_path)
    class TimeoutRunner:
        executions = 0
        def __init__(self, gateway): pass
        def apply(self, **kwargs):
            self.executions += 1
            raise TimeoutError('may have changed the target')
    gateway, runner, service = application(request, guard, store, report, runner_type=TimeoutRunner)
    selection = choice(report)
    first = service.decide(selection=selection)
    assert first[1].status == 'RECONCILE_REQUIRED' and first == service.decide(selection=selection)
    with pytest.raises(PermissionError): service.decide(selection=choice(report))
    assert runner.executions == 1


def test_state_drift_and_apply_stage_cannot_be_bypassed(tmp_path):
    request, guard, store, _, report = prepared(tmp_path)
    gateway, runner, service = application(request, guard, store, report)
    gateway.state['src/access.py'] = REPAIRS[0].after
    with pytest.raises(PermissionError): service.decide(selection=choice(report))
    assert runner.executions == 0
    second = web_lab_request()
    second = second.model_copy(update={'patch': second.patch.model_copy(update={'selected_stages': ('PATCH_PREPARE', 'PATCH_VERIFY')})})
    _, _, other_store, _, other_report = prepared(tmp_path, request=second)
    assert other_store.get(other_report.core.decision_request_ref)['payload']['options'] == ['REPORT_ONLY']


def test_verification_cache_does_not_hide_twin_state_drift(tmp_path):
    request, _, _, verifier, report = prepared(tmp_path)
    proposal = report.core.patch_result.proposals[-1]
    assert verifier.verify(proposal) == report.core.patch_result.verification_results[-1]
    assert verifier.executions == 1
    verifier.state['src/access.py'] = REPAIRS[0].after
    with pytest.raises(ValueError, match='state drift'): verifier.verify(proposal)


def test_runner_rejects_wrong_application_intent_before_source_change(tmp_path):
    from app.agents.patch.contracts import PatchDecisionRequest
    request, guard, store, _, report = prepared(tmp_path)
    gateway, runner, service = application(request, guard, store, report)
    selection = choice(report)
    decision = PatchDecisionRequest.model_validate(store.get(report.core.decision_request_ref)['payload'])
    proposal = report.core.patch_result.proposals[-1]
    lease = gateway.begin(selection=selection, decision=decision, proposal=proposal)
    with pytest.raises(PermissionError):
        runner.apply(lease=lease, proposal=proposal, idempotency_key=uuid4())
    assert runner.executions == 0 and gateway.state == request.patch.snapshot.values


def test_real_web_requires_exact_approval_and_real_runner(tmp_path):
    request = web_lab_request()
    request = request.model_copy(update={'patch': request.patch.model_copy(update={
        'binding': request.patch.binding.model_copy(update={'environment_kind': 'REAL'}),
        'verification_environment_id': uuid4()})})
    guard = ResolvedWebContextGuard(lambda binding: request)
    _, _, store, _, report = prepared(tmp_path, request=request, guard=guard)
    assert report.core.patch_result.status == 'DONE'
    assert store.get(report.core.decision_request_ref)['payload']['options'] == ['REPORT_ONLY', 'APPLY_REAL']
    service = WebPatchApplicationService(request=request, web_context_ref=report.web_context_ref,
        guard=guard, store=store, gateway=None)
    with pytest.raises(PermissionError, match='exact Real'):
        service.decide(selection=choice(report, 'APPLY_REAL'))
    with pytest.raises(RuntimeError, match='no application runner'):
        service.decide(selection=choice(report, 'APPLY_REAL', approval=uuid4()))


def test_ollama_uses_same_draft_schema_with_web_prompt_and_exact_source(tmp_path):
    calls, audits = [], []
    def handle(request):
        body = json.loads(request.content)
        calls.append(body)
        ctx = json.loads(body['messages'][1]['content'])
        assert ctx['request']['research_query']['domain'] == 'WEB'
        assert 'Web specialization' in body['messages'][0]['content']
        repair = ctx['web_repair_choices'][0]
        draft = Draft(family=repair['family'], capability_id=repair['capability_id'],
            capability_version=repair['capability_version'],
            changes=({'field': repair['path'], 'before': ctx['request']['snapshot']['values'][repair['path']],
                      'after': repair['reviewed_after']},), rationale=repair['purpose'], alternatives=tuple(repair['alternatives']))
        return httpx.Response(200, json={'done': True, 'done_reason': 'stop', 'model': 'qwen3.5:2b',
            'message': {'content': draft.model_dump_json()}})
    model = OllamaModel(client=httpx.Client(transport=httpx.MockTransport(handle)))
    planner = StructuredModelPlanner(model, model_name='mock-ollama', audit_sink=audits.append)
    _, _, _, _, report = prepared(tmp_path, planner=planner)
    assert report.core.patch_result.status == 'DONE' and len(calls) == 1 and audits[0].outcome == 'ACCEPTED'
    assert calls[0]['think'] is False and calls[0]['format']['properties']['changes']
