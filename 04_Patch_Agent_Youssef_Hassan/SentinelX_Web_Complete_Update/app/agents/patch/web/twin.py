"""Isolated Web application lab: real in-process HTTP requests, reviewed source, no target network.

X-Lab-User is a controlled fixture identity, not a production authentication design.
Only exact bundled reviewed source bytes are executed. No model-authored code runs.
"""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
import json
import sqlite3
from threading import RLock
from uuid import uuid4

from starlette.applications import Starlette
from starlette.responses import JSONResponse, HTMLResponse, RedirectResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from starlette.middleware.base import BaseHTTPMiddleware

from ..contracts import (Binding, Finding, Snapshot, Check, PatchInput, ResearchQuery,
                        Draft, Change, Feedback, ApplicationLease, ApplicationReceipt)
from ..integrity import snapshot_digest
from .capabilities import REPAIRS, WebCapabilityRegistry
from .contracts import WebPatchInput, WebContext, WebEndpoint

FAMILIES = tuple(r.family for r in REPAIRS)


def web_lab_request(family='WEB_ACCESS_CONTROL'):
    registry = WebCapabilityRegistry()
    repair = registry.for_family(family)
    at = datetime.now(timezone.utc)
    binding = Binding(workspace_id=uuid4(), run_id=uuid4(), task_id=uuid4(), target_id=uuid4(),
        environment_id=uuid4(), environment_kind='TWIN', scope_ref=uuid4())
    proof = uuid4()
    refs = tuple(uuid4() for _ in range(4))
    values = {r.path: r.before for r in REPAIRS}
    snapshot = Snapshot(resource='web-lab/app', revision='web-fixture-v1', values=values,
        owned_fields=(repair.path,), digest=snapshot_digest('web-lab/app', 'web-fixture-v1', values), observed_at=at)
    patch = PatchInput(binding=binding, objective=f'Repair confirmed {family} in the isolated Web lab',
        selected_stages=('PATCH_PREPARE', 'PATCH_VERIFY', 'PATCH_APPLY'),
        finding=Finding(finding_id=uuid4(), asset_id=uuid4(), confirmed=True,
            root_cause=repair.purpose, evidence_refs=(proof,)), snapshot=snapshot,
        normal_use_rules=('Alice and Bob may read their own records; admin may read both.',
            'Preserve literal search, harmless preview text, valid profile updates and approved local redirects.',
            'HTTPS-only session cookie flow; application embedding is forbidden in this fixture.'),
        checks=tuple(Check(check_id=uuid4(), kind=kind, description=f'Independent {kind} HTTP checks',
            expectation='Reviewed Web lab route/identity assertions must pass', source_ref=uuid4())
            for kind in ('SECURITY', 'VARIATION', 'FUNCTIONAL', 'COMPATIBILITY')),
        capabilities=(repair.capability(),), available_evidence_refs=(proof,), context_refs=refs,
        repair_guidance=(repair.purpose,), recovery_constraints=('Restore only if no intervening source/build change occurred.',),
        authorization_expires_at=at+timedelta(hours=1), evidence_fresh_after=at-timedelta(minutes=1),
        verification_environment_id=binding.environment_id, verification_environment_ready=True,
        research_query=ResearchQuery(domain='WEB'))
    context = WebContext(origin='https://web-twin.invalid', component=snapshot.resource,
        build_revision=snapshot.revision, framework='Starlette controlled ASGI fixture',
        trust_boundary='HTTP input/controlled role -> server-side policy, SQL or HTML sink',
        endpoints=tuple(WebEndpoint(endpoint_id=uuid4(), path=path, methods=(method,),
            allowed_roles=('alice', 'bob', 'admin')) for path, method in (
                ('/records/{id}', 'GET'), ('/search', 'GET'), ('/preview', 'GET'),
                ('/profile', 'POST'), ('/session', 'GET'), ('/health', 'GET'), ('/redirect', 'GET'))),
        roles=('alice', 'bob', 'admin'), allowed_change_paths=(repair.path,), twin_properties=repair.fidelity)
    return WebPatchInput(patch=patch, web_context=context, confirmed_finding_ref=refs[0],
        current_state_ref=refs[1], required_functionality_ref=refs[2], recovery_context_ref=refs[3])


class WebLabGuard:
    def __init__(self, request):
        self.request, self.revoked = request, False

    def check(self, request):
        if self.revoked or request != self.request or request.patch.binding.environment_kind != 'TWIN':
            raise PermissionError('only this bound isolated Web Twin is authorized')


class WebLabPlanner:
    """Deterministic test planner, not an LLM fallback."""
    def __init__(self, registry=None):
        self.registry, self.last_call_id = registry or WebCapabilityRegistry(), None

    def propose(self, *, system, context, schema):
        self.last_call_id = uuid4()
        patch = PatchInput.model_validate(context['request'])
        repair = self.registry.for_family(patch.capabilities[0].family)
        return Draft(family=repair.family, capability_id=repair.capability_id,
            capability_version=repair.version,
            changes=(Change(field=repair.path, before=patch.snapshot.values[repair.path], after=repair.after),),
            rationale=repair.purpose, alternatives=repair.alternatives,
            limits=('Bundled reviewed Web source template only; production framework applicability needs review.',),
            research_source_ids=tuple(s['source_id'] for s in (context.get('research_bundle') or {}).get('sources', [])[:3]))


def build_web_app(values):
    """Compile only exact pre-reviewed fixture modules, then exercise them via ASGI."""
    if set(values) != {r.path for r in REPAIRS}:
        raise ValueError('Web lab requires its complete reviewed source bundle')
    modules = {}
    for repair in REPAIRS:
        source = values[repair.path]
        if source not in (repair.before, repair.after):
            raise ValueError('unreviewed source/config cannot execute in Web Twin')
        if repair.path.endswith('.py'):
            namespace = {}
            exec(compile(source, repair.path, 'exec'), namespace)
            modules[repair.family] = namespace
    cookies = json.loads(values['config/session.json'])
    headers = json.loads(values['config/headers.json'])

    def actor(request):
        value = request.headers.get('X-Lab-User')
        return value if value in ('alice', 'bob', 'admin') else None

    def record(request):
        user = actor(request)
        if user is None:
            return JSONResponse({'error': 'authentication required'}, status_code=401)
        owner = {'1': 'alice', '2': 'bob'}.get(request.path_params['id'])
        if owner is None:
            return JSONResponse({'error': 'missing'}, status_code=404)
        if not modules['WEB_ACCESS_CONTROL']['can_read'](user, owner):
            return JSONResponse({'error': 'forbidden'}, status_code=403)
        return JSONResponse({'owner': owner, 'record': request.path_params['id']})

    def search(request):
        with sqlite3.connect(':memory:') as db:
            db.execute('CREATE TABLE people (name TEXT)')
            db.executemany('INSERT INTO people VALUES (?)', [('alice',), ('bob',), ("o'reilly",)])
            rows = modules['WEB_SQLI']['lookup'](db, request.query_params.get('name', ''))
        return JSONResponse({'names': [r[0] for r in rows]})

    def preview(request):
        return HTMLResponse(modules['WEB_XSS']['render_message'](request.query_params.get('message', '')))

    def profile(request):
        if request.cookies.get('lab-session') != 'controlled-alice':
            return JSONResponse({'error': 'authentication required'}, status_code=401)
        if not modules['WEB_CSRF']['allow_write']('controlled-csrf', request.headers.get('X-CSRF-Token', '')):
            return JSONResponse({'error': 'csrf rejected'}, status_code=403)
        return JSONResponse({'updated': True})

    def session(request):
        response = JSONResponse({'session': 'controlled fixture'})
        response.set_cookie('lab-session', 'controlled-alice', **cookies)
        return response

    def redirect(request):
        return RedirectResponse(modules['WEB_REDIRECT']['destination'](request.query_params.get('next', '/dashboard')))

    app = Starlette(routes=[Route('/health', lambda r: JSONResponse({'healthy': True})),
        Route('/whoami', lambda r: JSONResponse({'actor': actor(r)})), Route('/records/{id}', record),
        Route('/search', search), Route('/preview', preview), Route('/profile', profile, methods=['POST']),
        Route('/session', session), Route('/redirect', redirect)])

    async def response_headers(request, call_next):
        response = await call_next(request)
        for name, value in headers.items():
            if value:
                response.headers[name] = value
        return response
    app.add_middleware(BaseHTTPMiddleware, dispatch=response_headers)
    return app


def exercise_web_app(values, family):
    """Independent expectations owned by the fixture, not generated from the proposed after value."""
    observations = []
    with TestClient(build_web_app(values), base_url='https://web-twin.invalid', follow_redirects=False,
                    raise_server_exceptions=False) as client:
        def request(method, path, **kwargs):
            response = client.request(method, path, **kwargs)
            observations.append({'method': method, 'path': path, 'status': response.status_code,
                'body': response.text[:240], 'headers': {k: response.headers[k] for k in
                    ('content-type', 'location', 'x-content-type-options', 'x-frame-options') if k in response.headers}})
            return response
        controls = (request('GET', '/health').status_code == 200 and
            request('GET', '/whoami', headers={'X-Lab-User': 'alice'}).json()['actor'] == 'alice')
        user = {'X-Lab-User': 'alice'}
        functional = request('GET', '/records/1', headers=user).status_code == 200
        compatibility = request('GET', '/records/2', headers={'X-Lab-User': 'admin'}).status_code == 200
        if family == 'WEB_ACCESS_CONTROL':
            security = request('GET', '/records/2', headers=user).status_code == 403
            variation = (request('GET', '/records/1', headers={'X-Lab-User': 'bob'}).status_code == 403
                         and request('GET', '/records/1').status_code == 401)
        elif family == 'WEB_SQLI':
            security = request('GET', '/search', params={'name': "' OR 1=1 --"}).json()['names'] == []
            variation = request('GET', '/search', params={'name': "alice' OR 'x'='x"}).json()['names'] == []
            functional = functional and request('GET', '/search', params={'name': 'alice'}).json()['names'] == ['alice']
            literal = request('GET', '/search', params={'name': "o'reilly"})
            compatibility = compatibility and literal.status_code == 200 and literal.json()['names'] == ["o'reilly"]
        elif family == 'WEB_XSS':
            security = request('GET', '/preview', params={'message': '<b>control</b>'}).text == '<p>&lt;b&gt;control&lt;/b&gt;</p>'
            variation = '&lt;img' in request('GET', '/preview', params={'message': '<img src=x>'}).text
            functional = functional and request('GET', '/preview', params={'message': 'Hello'}).text == '<p>Hello</p>'
        elif family == 'WEB_CSRF':
            client.cookies.set('lab-session', 'controlled-alice')
            security = request('POST', '/profile').status_code == 403
            variation = request('POST', '/profile', headers={'X-CSRF-Token': 'wrong'}).status_code == 403
            functional = functional and request('POST', '/profile', headers={'X-CSRF-Token': 'controlled-csrf'}).status_code == 200
            client.cookies.clear()
            compatibility = compatibility and request('POST', '/profile', headers={'X-CSRF-Token': 'controlled-csrf'}).status_code == 401
        elif family == 'WEB_COOKIE':
            response = request('GET', '/session')
            cookie = response.headers.get('set-cookie', '').lower()
            security, variation = 'secure' in cookie and 'httponly' in cookie, 'samesite=lax' in cookie
            functional = functional and response.status_code == 200
        elif family == 'WEB_HEADERS':
            response = request('GET', '/health')
            security = response.headers.get('x-content-type-options') == 'nosniff'
            variation = request('GET', '/records/1', headers=user).headers.get('x-frame-options') == 'DENY'
        elif family == 'WEB_REDIRECT':
            security = request('GET', '/redirect', params={'next': 'https://untrusted.invalid/path'}).headers['location'] == '/dashboard'
            variation = request('GET', '/redirect', params={'next': '//untrusted.invalid/path'}).headers['location'] == '/dashboard'
            functional = functional and request('GET', '/redirect', params={'next': '/account'}).headers['location'] == '/account'
        else:
            raise ValueError('unregistered Web fixture family')
    return {'SECURITY': bool(security), 'VARIATION': bool(variation),
            'FUNCTIONAL': bool(functional), 'COMPATIBILITY': bool(compatibility)}, bool(controls), observations


class WebTwinVerifier:
    def __init__(self, request, guard, *, evidence_sink, registry=None):
        self.request, self.guard, self.sink = request, guard, evidence_sink
        self.registry = registry or WebCapabilityRegistry()
        self.state = deepcopy(request.patch.snapshot.values)
        self.cache, self.executions, self.rollback_verified = {}, 0, False

    def verify(self, proposal):
        self.guard.check(self.request)
        self.registry.validate_proposal(self.request, proposal)
        if self.state != self.request.patch.snapshot.values:
            raise ValueError('Web Twin state drift')
        if proposal.proposal_digest in self.cache:
            return self.cache[proposal.proposal_digest]
        self.executions += 1
        original = deepcopy(self.state)
        baseline, healthy_before, before_http = exercise_web_app(original, proposal.draft.family)
        try:
            for change in proposal.draft.changes:
                self.state[change.field] = change.after
            outcomes, healthy_after, after_http = exercise_web_app(self.state, proposal.draft.family)
            tested_digest = snapshot_digest(proposal.resource, proposal.source_revision, self.state)
        finally:
            for change in proposal.rollback_changes:
                if self.state.get(change.field) == change.before:
                    self.state[change.field] = change.after
            self.rollback_verified = self.state == original
            if not self.rollback_verified:
                raise RuntimeError('Web Twin source rollback failed')
        _, healthy_restored, _ = exercise_web_app(self.state, proposal.draft.family)
        controls = healthy_before and healthy_after and healthy_restored and not baseline['SECURITY']
        evidence = self.sink({'kind': 'WEB_ASGI_HTTP_PREVERIFICATION', 'proposal_digest': proposal.proposal_digest,
            'verification_environment_id': str(self.request.patch.verification_environment_id),
            'baseline': baseline, 'before_http': before_http, 'after_http': after_http,
            'outcomes': outcomes, 'rollback_verified': self.rollback_verified, 'controls_passed': controls})
        if not isinstance(evidence, type(proposal.proposal_id)):
            raise ValueError('evidence store must assign a UUID')
        feedback = Feedback(binding=proposal.binding, proposal_digest=proposal.proposal_digest,
            tested_state_digest=tested_digest, independent_expectations=True,
            results={c.check_id: 'PASS' if outcomes[c.kind] else 'FAIL' for c in proposal.checks},
            evidence_refs=(evidence,), summary='Executed isolated ASGI HTTP requests and reviewed role/flow assertions; source restored.',
            verified_at=datetime.now(timezone.utc), verification_environment_id=self.request.patch.verification_environment_id,
            verification_environment_kind='TWIN', controls_passed=bool(controls))
        self.cache[proposal.proposal_digest] = feedback
        return feedback


class WebTwinGateway:
    """In-process lab only. A deployed gateway must supply durable locks/claims/reconciliation."""
    def __init__(self, request, guard, store, registry=None):
        self.request, self.guard, self.store = request, guard, store
        self.registry = registry or WebCapabilityRegistry()
        self.state = deepcopy(request.patch.snapshot.values)
        self.claims, self.completed = {}, {}
        self.lock, self.active, self.active_key, self.unresolved = RLock(), None, None, False

    def begin(self, *, selection, decision, proposal):
        with self.lock:
            self.guard.check(self.request)
            self.registry.validate_proposal(self.request, proposal)
            if (selection.option != 'APPLY_TWIN' or decision.binding != self.request.patch.binding
                or 'PATCH_APPLY' not in self.request.patch.selected_stages):
                raise PermissionError('Web lab cannot apply to a Real target')
            key, signature = selection.idempotency_key, (selection.decision_request_ref, proposal.proposal_digest)
            if key in self.claims:
                if self.claims[key] != signature:
                    raise PermissionError('Web application idempotency conflict')
                if key in self.completed:
                    return self.completed[key]
                raise RuntimeError('Web claim unresolved; reconcile before retry')
            if self.unresolved or self.active or self.state != self.request.patch.snapshot.values:
                raise PermissionError('Web resource busy, changed or awaiting reconciliation')
            lease = ApplicationLease(lease_id=uuid4(), binding=proposal.binding,
                proposal_digest=proposal.proposal_digest, current_snapshot=self.request.patch.snapshot,
                twin_policy_authorized=True)
            self.claims[key], self.active = signature, lease.lease_id
            self.active_key = key
            return lease

    def finish(self, *, lease, selection, outcome):
        with self.lock:
            if (self.active != lease.lease_id or selection.idempotency_key != self.active_key
                or selection.idempotency_key not in self.claims or selection.idempotency_key in self.completed):
                raise PermissionError('Web claim/lease mismatch')
            ref = self.store.put(workspace_id=lease.binding.workspace_id, environment_id=lease.binding.environment_id,
                kind='patch_application_outcome', payload=outcome.model_dump(mode='json'))
            self.completed[selection.idempotency_key] = (ref, outcome)
            self.active, self.active_key, self.unresolved = None, None, outcome.status == 'RECONCILE_REQUIRED'
            return ref


class WebTwinRunner:
    def __init__(self, gateway):
        self.gateway, self.executions = gateway, 0

    def apply(self, *, lease, proposal, idempotency_key):
        gateway = self.gateway
        with gateway.lock:
            gateway.guard.check(gateway.request)
            gateway.registry.validate_proposal(gateway.request, proposal)
            if (gateway.active != lease.lease_id or idempotency_key != gateway.active_key
                or lease.current_snapshot.values != gateway.state):
                raise PermissionError('Web state or active lease changed before dispatch')
            self.executions += 1
            for change in proposal.draft.changes:
                gateway.state[change.field] = change.after
            outcomes, controls, observations = exercise_web_app(gateway.state, proposal.draft.family)
            evidence = gateway.store.put(workspace_id=lease.binding.workspace_id,
                environment_id=lease.binding.environment_id, kind='web_application_evidence',
                payload={'proposal_digest': proposal.proposal_digest, 'outcomes': outcomes,
                    'controls_passed': controls, 'http': observations, 'isolated_asgi_lab': True})
            return ApplicationReceipt(binding=lease.binding, proposal_digest=proposal.proposal_digest,
                outcome='APPLIED' if controls and all(outcomes.values()) else 'UNKNOWN',
                observed_values=deepcopy(gateway.state), observed_revision='web-fixture-v2',
                observed_at=datetime.now(timezone.utc), evidence_refs=(evidence,),
                summary='Reviewed source applied to isolated Web Twin; HTTP checks executed; independent Retest still required.')
