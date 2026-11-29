"""Deterministic typed-configuration lab. NOT a Linux, TLS or network emulator.

Exercises four distinct configuration repair classes, independent predicates,
functional rejection and rollback. Real adapters and OS-level proof remain
separate runner integration work; no host commands or network writes occur here.
"""
from datetime import datetime, timezone, timedelta
from uuid import uuid4
from .agent import assert_proposal_integrity
from .contracts import (Binding, Finding, Snapshot, Capability, Check, PatchInput, Draft, Change,
                        Feedback, ApplicationLease, ApplicationReceipt)
from .integrity import snapshot_digest

CASES = {
    'TLS': ('tls.protocols', ['TLSv1', 'TLSv1.2', 'TLSv1.3'], ['TLSv1.2', 'TLSv1.3']),
    'SSH': ('ssh.password_auth', True, False),
    'FIREWALL': ('firewall.allowed_sources', ['0.0.0.0/0', '10.20.0.10/32'], ['10.20.0.10/32']),
    'PACKAGE': ('package.version', '1.0.0', '1.0.1'),
}


def lab_request(family='TLS'):
    field, before, after = CASES[family]
    now = datetime.now(timezone.utc)
    binding = Binding(workspace_id=uuid4(), run_id=uuid4(), task_id=uuid4(), target_id=uuid4(),
        environment_id=uuid4(), environment_kind='TWIN', scope_ref=uuid4())
    proof = uuid4()
    values = {field: before, 'health': True, 'management_access': True}
    snap = Snapshot(resource='lab/service', revision='fixture-v1', values=values, owned_fields=(field,),
        digest=snapshot_digest('lab/service', 'fixture-v1', values), observed_at=now)
    return PatchInput(binding=binding, objective=f'Repair lab {family} configuration',
        selected_stages=('PATCH_PREPARE', 'PATCH_VERIFY', 'PATCH_APPLY'),
        finding=Finding(finding_id=uuid4(), asset_id=uuid4(), confirmed=True,
            root_cause=f'Lab insecure {field}', evidence_refs=(proof,)), snapshot=snap,
        normal_use_rules=('Preserve service health and management access; keep supported clients working.',),
        checks=tuple(Check(check_id=uuid4(), kind=k, description=k+' lab control',
            expectation='Reviewed lab predicate must pass', source_ref=uuid4())
            for k in ('SECURITY', 'VARIATION', 'FUNCTIONAL', 'COMPATIBILITY')),
        capabilities=(Capability(capability_id='lab.'+family.lower(), version='1', family=family,
            allowed_fields=(field,), reviewed=True, supports_rollback=True),),
        available_evidence_refs=(proof,), repair_guidance=(f'Reviewed lab target value: {after}',),
        recovery_constraints=('Restore only when the current state matches this proposal.',),
        authorization_expires_at=now+timedelta(hours=1), evidence_fresh_after=now-timedelta(minutes=1),
        verification_environment_id=binding.environment_id, verification_environment_ready=True)


class LabGuard:
    """Allow only a single explicitly registered synthetic request."""
    def __init__(self, request):
        self.request = request
        self.revoked = False
    def check(self, request):
        if self.revoked or request != self.request or request.binding.environment_kind != 'TWIN':
            raise PermissionError('lab request not authorized')


class LabPlanner:
    def __init__(self):
        self.last_call_id = None
    def propose(self, *, system, context, schema):
        self.last_call_id = uuid4()
        req = PatchInput.model_validate(context['request'])
        cap = req.capabilities[0]
        field, _, after = CASES[cap.family]
        return Draft(family=cap.family, capability_id=cap.capability_id, capability_version=cap.version,
            changes=(Change(field=field, before=req.snapshot.values[field], after=after),),
            rationale='Use the reviewed synthetic lab repair; preserve normal-use predicates.',
            alternatives=('Keep the finding open if the compatibility control fails.',),
            limits=('Typed configuration fixture only; does not prove OS or network behavior.',),
            research_source_ids=tuple(s['source_id'] for s in (context.get('research_bundle') or {}).get('sources', [])[:3]))


class LabVerifier:
    def __init__(self, request, guard, evidence_sink=None):
        self.request, self.guard = request, guard
        self.evidence_sink = evidence_sink
        self.state = dict(request.snapshot.values)
        self.cache = {}
        self.evidence = {}
        self.executions = 0
        self.rollback_verified = False

    def verify(self, proposal):
        self.guard.check(self.request)
        assert_proposal_integrity(proposal)
        if proposal.binding != self.request.binding:
            raise PermissionError('binding mismatch')
        if proposal.proposal_digest in self.cache:
            return self.cache[proposal.proposal_digest]
        if self.state != self.request.snapshot.values:
            raise ValueError('lab state drift')
        self.executions += 1
        original = dict(self.state)
        try:
            for change in proposal.draft.changes:
                if change.before != self.state[change.field]:
                    raise ValueError('stale before state')
                self.state[change.field] = change.after
            family = proposal.draft.family
            field, _, expected = CASES[family]
            actual = self.state[field]
            security = (actual == expected)
            functional = self.state['health'] and self.state['management_access']
            if family == 'TLS':
                functional = functional and 'TLSv1.2' in actual and 'TLSv1.3' in actual
            elif family == 'FIREWALL':
                functional = functional and '10.20.0.10/32' in actual
            outcomes = {c.check_id: ('PASS' if (functional if c.kind in ('FUNCTIONAL', 'COMPATIBILITY') else security) else 'FAIL') for c in proposal.checks}
            payload = {'before': original, 'after': dict(self.state), 'results': {str(k): v for k,v in outcomes.items()},
                'environment_id': str(self.request.verification_environment_id)}
            ref = self.evidence_sink(payload) if self.evidence_sink else uuid4()
            self.evidence[ref] = payload
            result = Feedback(proposal_digest=proposal.proposal_digest, binding=proposal.binding,
                tested_state_digest=snapshot_digest(self.request.snapshot.resource, self.request.snapshot.revision, self.state), independent_expectations=True,
                results=outcomes, evidence_refs=(ref,), summary='Executed reviewed typed-config predicates; no OS/network claims.',
                verified_at=datetime.now(timezone.utc), verification_environment_id=self.request.verification_environment_id,
                verification_environment_kind='TWIN', controls_passed=True)
        finally:
            # Execute inverse changes, then prove the fixture was restored.
            for ch in proposal.rollback_changes:
                if ch.field in self.state and self.state[ch.field] == ch.before:
                    self.state[ch.field] = ch.after
            self.rollback_verified = self.state == original
            if not self.rollback_verified:
                raise RuntimeError('lab recovery failed')
        self.cache[proposal.proposal_digest] = result
        return result


class LabApplicationGateway:
    """Process-local synthetic Twin gateway; production needs a durable atomic gateway."""
    def __init__(self, request, guard, store):
        self.request, self.guard, self.store = request, guard, store
        self.state = dict(request.snapshot.values)
        self.claims = {}
        self.completed = {}

    def begin(self, *, selection, decision, proposal):
        self.guard.check(self.request)
        if selection.option != 'APPLY_TWIN' or decision.binding != self.request.binding:
            raise PermissionError('lab authorizes only its bound Twin')
        key = selection.idempotency_key
        signature = (selection.decision_request_ref, selection.option, proposal.proposal_digest)
        if key in self.claims:
            if self.claims[key] != signature:
                raise PermissionError('idempotency key reused for a different application')
            if key not in self.completed:
                raise RuntimeError('application claim is unresolved; reconcile before retry')
            return self.completed[key]
        if self.state != self.request.snapshot.values:
            raise PermissionError('lab current state drifted')
        self.claims[key] = signature
        return ApplicationLease(lease_id=uuid4(), binding=proposal.binding,
            proposal_digest=proposal.proposal_digest, current_snapshot=self.request.snapshot,
            twin_policy_authorized=True)

    def finish(self, *, lease, selection, outcome):
        if selection.idempotency_key not in self.claims or selection.idempotency_key in self.completed:
            raise RuntimeError('application claim missing or already completed')
        ref = self.store.put(workspace_id=lease.binding.workspace_id,
            environment_id=lease.binding.environment_id, kind='patch_application_outcome',
            payload=outcome.model_dump(mode='json'))
        self.completed[selection.idempotency_key] = (ref, outcome)
        return ref


class LabApplicationRunner:
    """Applies a typed change only to the process-local fixture dictionary."""
    def __init__(self, gateway):
        self.gateway = gateway
        self.executions = 0

    def apply(self, *, lease, proposal, idempotency_key):
        if (lease.binding != self.gateway.request.binding or
            lease.current_snapshot.values != self.gateway.state):
            raise ValueError('lab state changed before dispatch')
        self.executions += 1
        for change in proposal.draft.changes:
            if self.gateway.state.get(change.field) != change.before:
                raise ValueError('lab before-state mismatch')
            self.gateway.state[change.field] = change.after
        evidence = self.gateway.store.put(workspace_id=lease.binding.workspace_id,
            environment_id=lease.binding.environment_id, kind='lab_application_evidence',
            payload={'proposal_digest': proposal.proposal_digest,
                     'observed_values': dict(self.gateway.state), 'synthetic': True})
        return ApplicationReceipt(binding=lease.binding, proposal_digest=proposal.proposal_digest,
            outcome='APPLIED', observed_values=dict(self.gateway.state),
            observed_revision='fixture-v2', observed_at=datetime.now(timezone.utc),
            evidence_refs=(evidence,), summary='Synthetic typed configuration applied; no host or network modified.')
