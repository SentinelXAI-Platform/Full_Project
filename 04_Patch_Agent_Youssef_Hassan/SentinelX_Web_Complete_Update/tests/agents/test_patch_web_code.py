"""Generic source mode: no fixed-after registry, fail-closed verification and compatible handoffs."""
from copy import deepcopy
from pathlib import Path
import os
from uuid import uuid4
import json
import httpx
import pytest
from pydantic import ValidationError
from jsonschema import Draft202012Validator

from app.agents.patch.contracts import Draft, Change, PatchSelection
from app.agents.patch.agent import DraftRejected
from app.agents.patch.storage import LocalArtifactStore
from app.agents.patch.web.code.contracts import CodeRepairInput
from app.agents.patch.web.code.demo import demo_request
from app.agents.patch.web.code.engine import CodeRepairService, CodeApplicationService
from app.agents.patch.web.code.registry import SourceEditRegistry
from app.agents.patch.web.code.research import GeneralWebResearcher, ModelGuideSelector, INDEX
from app.agents.patch.web.code.model import SourceOllamaModel
from app.agents.patch.web.code.sandbox import DockerSandbox, ProcessResult
from app.agents.patch.web.code.source import LocalCodeGuard, read_source

IMAGE = 'sha256:' + 'a' * 64
FIX = '''def page_size(value, maximum=100):
    try:
        size = int(value)
    except (ValueError, TypeError):
        size = 0
    return min(size if size > 0 else 20, maximum)
'''


class SequencePlanner:
    def __init__(self, afters=(FIX,)):
        self.afters, self.calls = afters, []

    def propose(self, *, system, context, schema):
        self.calls.append((system, context))
        before = context['request']['snapshot']['values']['pagination.py']
        return Draft(family='WEB_CODE', capability_id='web.source_edit', capability_version='1',
            changes=(Change(field='pagination.py', before=before, after=self.afters[min(len(self.calls)-1, len(self.afters)-1)]),),
            rationale='Generate input bounds and invalid-input fallback from the owner contract.')


class SimulatedChecks:
    """Protocol-only unit-test double. Actual generated code is NEVER executed on the host."""
    def __init__(self, ready=True, inconclusive=False):
        self.is_ready, self.inconclusive = ready, inconclusive

    def ready(self, plan): return self.is_ready

    def run(self, values, paths, plan, check):
        fixed = values['pagination.py'] == FIX
        status = 'PASS' if fixed or check.kind in ('FUNCTIONAL', 'COMPATIBILITY') else 'FAIL'
        if self.inconclusive: status = 'INCONCLUSIVE'
        return {'check_id': str(check.check_id), 'kind': check.kind, 'status': status, 'output': 'independent assertion'}


def prepared(tmp_path, planner=None, sandbox=None, request=None):
    request = request or demo_request(IMAGE)
    guard = LocalCodeGuard(request)
    store = LocalArtifactStore(tmp_path, workspace_id=request.web.patch.binding.workspace_id)
    planner, sandbox = planner or SequencePlanner(), sandbox or SimulatedChecks()
    service = CodeRepairService(planner=planner, guard=guard, store=store, sandbox=sandbox)
    report = service.prepare(request)
    return request, guard, store, planner, sandbox, service, report


def test_generated_mode_preserves_new_bytes_no_fixed_after_and_strict_common_envelope(tmp_path):
    request, guard, store, planner, _, service, report = prepared(tmp_path)
    result = report.web.core.patch_result
    assert result.status == 'DONE', result.reason
    assert result.proposals[-1].draft.changes[0].after == FIX
    assert service.last_verifier.rollback_verified
    assert service.last_verifier.state == request.web.patch.snapshot.values
    system, context = planner.calls[0]
    assert 'copying its exact reviewed_after' not in system
    assert 'web_repair_choices' not in context
    assert 'trusted_test_files' not in json.dumps(context)
    assert 'reviewed_after' not in json.dumps(SourceEditRegistry(request).model_choices(request.web))
    schema = json.loads(Path('docs/contracts/agentic-v1/agent-result.schema.json').read_text())
    Draft202012Validator(schema).validate(report.web.core.agent_result)
    assert str(report.code_context_ref) in report.web.core.agent_result['artifact_refs']
    view = store.get(report.web.web_proposal_refs[0])['payload']
    exact = store.get(view['exact_change_ref'])['payload']
    assert '+    try:' in exact['files'][0]['unified_diff']


def test_independent_failure_causes_model_revision(tmp_path):
    wrong = 'def page_size(value, maximum=100):\n    return min(int(value), maximum)\n'
    *_, planner, sandbox, service, report = prepared(tmp_path, planner=SequencePlanner((wrong, FIX)))
    assert report.web.core.patch_result.status == 'DONE'
    assert len(planner.calls) == 2
    assert len(report.web.core.patch_result.verification_results) == 2
    assert 'independent assertion' in json.dumps(planner.calls[1][1])


@pytest.mark.parametrize('sandbox', [SimulatedChecks(ready=False), SimulatedChecks(inconclusive=True)])
def test_missing_or_inconclusive_execution_cannot_be_approved(tmp_path, sandbox):
    *_, store, planner, box, service, report = prepared(tmp_path, sandbox=sandbox)
    assert report.web.core.patch_result.status != 'DONE'
    assert 'APPLY_TWIN' not in store.get(report.web.core.decision_request_ref)['payload']['options']


def test_report_and_apply_with_idempotency_and_independent_retest_required(tmp_path):
    request, guard, store, _, sandbox, _, report = prepared(tmp_path)
    app = CodeApplicationService(request=request, report=report, guard=guard, store=store, sandbox=sandbox)
    decision = report.web.core.decision_request_ref
    _, recommendation = app.decide(selection=PatchSelection(decision_request_ref=decision,
        option='REPORT_ONLY', idempotency_key=uuid4()))
    assert recommendation.status == 'REPORT_READY' and app.runner.executions == 0
    choice = PatchSelection(decision_request_ref=decision, option='APPLY_TWIN', idempotency_key=uuid4())
    first = app.decide(selection=choice)
    assert first == app.decide(selection=choice)
    assert first[1].status == 'APPLIED' and first[1].retest_required and app.runner.executions == 1


def test_changed_independent_test_plan_cannot_reuse_approval(tmp_path):
    request, guard, store, _, sandbox, _, report = prepared(tmp_path)
    data = request.model_dump(mode='json')
    data['test_plan']['trusted_test_files']['assertions.py'] = 'print("weakened")'
    changed = CodeRepairInput.model_validate(data)
    app = CodeApplicationService(request=changed, report=report, guard=LocalCodeGuard(changed), store=store, sandbox=sandbox)
    with pytest.raises(PermissionError, match='test plan changed'):
        app.decide(selection=PatchSelection(decision_request_ref=report.web.core.decision_request_ref,
            option='APPLY_TWIN', idempotency_key=uuid4()))


@pytest.mark.parametrize('path,after', [('other.py', FIX), ('../escape.py', FIX), ('pagination.py', 'broken python(')])
def test_unowned_escape_or_invalid_syntax_rejected(path, after):
    request = demo_request(IMAGE)
    draft = Draft(family='WEB_CODE', capability_id='web.source_edit', capability_version='1',
        changes=(Change(field=path, before=request.web.patch.snapshot.values['pagination.py'], after=after),), rationale='test')
    with pytest.raises((ValueError, DraftRejected)):
        SourceEditRegistry(request).materialize_draft(request.web, draft)


def test_arbitrary_new_solution_and_multiple_owned_files_are_supported():
    data = demo_request(IMAGE).model_dump(mode='json')
    patch = data['web']['patch']
    patch['snapshot']['values']['settings.json'] = '{"limit": 1000000}'
    patch['snapshot']['owned_fields'].append('settings.json')
    patch['capabilities'][0]['allowed_fields'].append('settings.json')
    data['web']['web_context']['allowed_change_paths'].append('settings.json')
    data['policy']['existing_paths'].append('settings.json')
    from app.agents.patch.integrity import snapshot_digest
    snap = patch['snapshot']
    snap['digest'] = snapshot_digest(snap['resource'], snap['revision'], snap['values'])
    request = CodeRepairInput.model_validate(data)
    alternate = FIX + '\n# an independently generated implementation\n'
    draft = Draft(family='WEB_CODE', capability_id='web.source_edit', capability_version='1',
        changes=(Change(field='pagination.py', before=snap['values']['pagination.py'], after=alternate),
            Change(field='settings.json', before=snap['values']['settings.json'], after='{"limit": 100}')), rationale='two files')
    assert SourceEditRegistry(request).materialize_draft(request.web, draft) == draft


def test_scoped_source_reader_and_drift_guard(tmp_path):
    request = demo_request(IMAGE)
    path = tmp_path / 'pagination.py'
    path.write_text(request.web.patch.snapshot.values['pagination.py'])
    guard = LocalCodeGuard(request, tmp_path)
    guard.check(request)
    path.write_text(FIX)
    with pytest.raises(PermissionError, match='changed'):
        guard.check(request)
    (tmp_path / 'alias.py').symlink_to(path)
    with pytest.raises(PermissionError, match='symlink'):
        read_source(tmp_path, ('alias.py',))
    with pytest.raises(ValueError): read_source(tmp_path, ('.env',))


def test_dynamic_official_catalogue_discovers_guide_outside_old_seven():
    urls = []
    def respond(req):
        urls.append(str(req.url))
        if str(req.url) == INDEX:
            body = '<a href="cheatsheets/Input_Validation_Cheat_Sheet.html">Input</a><a href="https://evil.invalid/cheatsheets/Input.html">bad</a>'
        else:
            body = '<article><p>Input validation: bound numeric requests and reject malformed input.</p></article>'
        return httpx.Response(200, text=body, headers={'content-type': 'text/html'})
    client = httpx.Client(transport=httpx.MockTransport(respond))
    provider = GeneralWebResearcher(client=client)
    request = demo_request(IMAGE).web.patch
    bundle = provider.research(request)
    assert bundle.sources and 'Input_Validation' in bundle.sources[0].url
    assert all('evil.invalid' not in url for url in urls)
    assert request.snapshot.values['pagination.py'] not in str(urls)
    assert bundle.query.domain == 'WEB'
    client.close()


def test_container_contract_never_runs_host_code_and_inconclusive_is_not_pass(tmp_path, monkeypatch):
    request = demo_request(IMAGE)
    calls = []
    from types import SimpleNamespace
    monkeypatch.setattr('app.agents.patch.web.code.sandbox.subprocess.run', lambda *a, **kw:
        SimpleNamespace(returncode=1, stderr='Error: No such object: ' + a[0][-1]))
    def execute(argv, timeout):
        calls.append(argv)
        return ProcessResult(0, 'partial', timeout=True)
    sandbox = DockerSandbox(executor=execute, docker='/bin/docker')
    result = sandbox.run(request.web.patch.snapshot.values, request.policy.existing_paths,
        request.test_plan, request.test_plan.checks[0])
    assert result['status'] == 'INCONCLUSIVE'
    argv = calls[0]
    for value in ('--network=none', '--read-only', '--cap-drop=ALL', '--pull=never', '--user=65534:65534'):
        assert value in argv
    assert argv[-2:] == ['/checks/assertions.py', 'SECURITY']


def test_early_success_exit_without_completed_assertions_is_inconclusive(monkeypatch):
    request = demo_request(IMAGE)
    from types import SimpleNamespace
    monkeypatch.setattr('app.agents.patch.web.code.sandbox.subprocess.run', lambda *a, **kw:
        SimpleNamespace(returncode=1, stderr='Error: No such object: ' + a[0][-1]))
    box = DockerSandbox(executor=lambda *args: ProcessResult(0, ''), docker='/bin/docker')
    result = box.run(request.web.patch.snapshot.values, request.policy.existing_paths,
        request.test_plan, request.test_plan.checks[0])
    assert result['status'] == 'INCONCLUSIVE'


def test_daemon_failure_does_not_prove_container_cleanup(monkeypatch):
    from types import SimpleNamespace
    request = demo_request(IMAGE)
    check = request.test_plan.checks[0]
    monkeypatch.setattr('app.agents.patch.web.code.sandbox.subprocess.run', lambda *a, **kw:
        SimpleNamespace(returncode=1, stderr='Cannot connect to the Docker daemon'))
    box = DockerSandbox(executor=lambda *args: ProcessResult(0, check.completion_marker), docker='/bin/docker')
    result = box.run(request.web.patch.snapshot.values, request.policy.existing_paths, request.test_plan, check)
    assert result['status'] == 'INCONCLUSIVE' and result['container_removed'] is False


def test_no_original_reproduction_cannot_claim_verified(tmp_path):
    class AlwaysPass(SimulatedChecks):
        def run(self, values, paths, plan, check):
            return {'check_id': str(check.check_id), 'kind': check.kind, 'status': 'PASS', 'output': 'no proof'}
    *_, store, planner, box, service, report = prepared(tmp_path, sandbox=AlwaysPass())
    assert report.web.core.patch_result.status == 'FAILED'
    assert 'APPLY_TWIN' not in store.get(report.web.core.decision_request_ref)['payload']['options']


def test_expired_local_authorization_rejected():
    from datetime import datetime, timezone, timedelta
    request = demo_request(IMAGE)
    patch = request.web.patch.model_copy(update={'authorization_expires_at': datetime.now(timezone.utc)-timedelta(seconds=1)})
    request = request.model_copy(update={'web': request.web.model_copy(update={'patch': patch})})
    with pytest.raises(PermissionError, match='expired'):
        LocalCodeGuard(request).check(request)


def test_model_selected_guides_cannot_escape_official_catalogue():
    allowed = INDEX + 'cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html'
    class SelectorPlanner:
        def propose(self, **kwargs):
            return Draft(family='GUIDANCE_ONLY', rationale='Relevant official guide',
                guidance=(allowed, 'https://evil.invalid/collect?secret=value'))
    selected = ModelGuideSelector(SelectorPlanner())(demo_request(IMAGE).web.patch, {allowed: 'SSRF'})
    assert selected == (allowed,)


def test_generic_model_adapter_context_and_output_limits_are_explicit():
    seen = []
    draft = SequencePlanner().propose(system='', context={'request': demo_request(IMAGE).web.patch.model_dump(mode='json')}, schema={})
    def response(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={'done': True, 'done_reason': 'stop', 'model': 'test-model',
            'message': {'content': draft.model_dump_json()}})
    client = httpx.Client(transport=httpx.MockTransport(response))
    model = SourceOllamaModel(model='test-model', client=client, context_tokens=16384, max_tokens=4096)
    model.with_structured_output(Draft)
    assert model.invoke([{'role': 'system', 'content': 'repair'}, {'role': 'user', 'content': '{}'}]) == draft
    assert seen[0]['options']['num_ctx'] == 16384 and seen[0]['think'] is False
    with pytest.raises(DraftRejected, match='context budget'):
        model.invoke([{'role': 'system', 'content': 'x' * 50000}])
    client.close()


def test_schema_and_example_match_additive_code_contract():
    root = Path('docs/contracts/patch-web-code-v1')
    schema = json.loads((root / 'code-repair-input.schema.json').read_text())
    example = json.loads((root / 'input.example.json').read_text())
    Draft202012Validator(schema).validate(example)
    assert CodeRepairInput.model_validate(example).policy.capability_id == 'web.source_edit'


@pytest.mark.skipif(not os.getenv('SENTINEL_CODE_DOCKER_IMAGE'), reason='explicit local immutable Docker test image required')
def test_real_docker_source_execution_and_reversible_candidate(tmp_path):
    """Runtime acceptance with a fixture planner, separate from live Qwen generation."""
    request = demo_request(os.environ['SENTINEL_CODE_DOCKER_IMAGE'])
    *_, store, planner, sandbox, service, report = prepared(tmp_path, request=request, sandbox=DockerSandbox())
    assert report.web.core.patch_result.status == 'DONE', report.web.core.patch_result.reason
    assert service.last_verifier.rollback_verified
    evidence = store.get(report.web.core.patch_result.verification_results[0].evidence_refs[0])['payload']
    assert next(r for r in evidence['baseline'] if r['kind'] == 'SECURITY')['status'] == 'FAIL'
    assert all(r['status'] == 'PASS' for r in evidence['candidate'])
    assert all(r['container_removed'] for k in ('baseline', 'candidate', 'restored') for r in evidence[k])
