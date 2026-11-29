"""Trusted decision/apply boundary. No model or browser can directly dispatch a patch."""
from datetime import datetime, timezone
from typing import Protocol
from uuid import UUID

from .agent import assert_proposal_integrity
from .contracts import (ApplicationLease, ApplicationOutcome, ApplicationReceipt,
                        PatchDecisionRequest, PatchRecommendation, PatchResult,
                        PatchSelection, Proposal)
from .integrity import snapshot_digest


class ApplicationStore(Protocol):
    def get(self, ref: UUID) -> dict: ...
    def put(self, *, workspace_id: UUID, environment_id: UUID, kind: str, payload: dict) -> UUID: ...


class ApplicationGateway(Protocol):
    def begin(self, *, selection: PatchSelection, decision: PatchDecisionRequest,
              proposal: Proposal) -> ApplicationLease | tuple[UUID, ApplicationOutcome]:
        """Atomically authorize scope/capability and approval, lock resource, compare current
        state, and claim idempotency key. A duplicate returns its stored outcome or raises
        a reconcile-required error; it must never issue a second executable lease.
        """
        ...

    def finish(self, *, lease: ApplicationLease, selection: PatchSelection,
               outcome: ApplicationOutcome) -> UUID:
        """Durably commit the outcome and release the lock. UNKNOWN must block replay."""
        ...


class ApplicationRunner(Protocol):
    def apply(self, *, lease: ApplicationLease, proposal: Proposal,
              idempotency_key: UUID) -> ApplicationReceipt:
        """Apply only the reviewed typed capability and return observed evidence."""
        ...


class PatchApplicationService:
    def __init__(self, *, store: ApplicationStore, gateway: ApplicationGateway,
                 twin_runner: ApplicationRunner | None = None,
                 real_runner: ApplicationRunner | None = None):
        self.store, self.gateway = store, gateway
        self.runners = {'APPLY_TWIN': twin_runner, 'APPLY_REAL': real_runner}

    def _load(self, ref, kind, workspace_id, environment_id):
        record = self.store.get(ref)
        if (record.get('id') != str(ref) or record.get('kind') != kind
            or record.get('workspace_id') != str(workspace_id)
            or record.get('environment_id') != str(environment_id)):
            raise PermissionError('artifact identity or environment mismatch')
        return record['payload']

    def decide(self, *, workspace_id: UUID, environment_id: UUID,
               selection: PatchSelection) -> tuple[UUID, ApplicationOutcome]:
        decision = PatchDecisionRequest.model_validate(self._load(
            selection.decision_request_ref, 'patch_decision_request', workspace_id, environment_id))
        if (decision.binding.workspace_id != workspace_id or decision.binding.environment_id != environment_id
            or selection.option not in decision.options):
            raise PermissionError('decision option or binding is not authorized')
        if selection.option != 'REPORT_ONLY' and 'PATCH_APPLY' not in decision.selected_stages:
            raise PermissionError('PATCH_APPLY was not selected for this run')
        result = PatchResult.model_validate(self._load(decision.result_ref, 'patch_result', workspace_id, environment_id))
        proposal = None
        if decision.proposal_ref:
            proposal = Proposal.model_validate(self._load(
                decision.proposal_ref, 'patch_proposal', workspace_id, environment_id))
            assert_proposal_integrity(proposal)
            if (proposal.binding != decision.binding or proposal.proposal_digest != decision.proposal_digest
                or not result.proposals or result.proposals[-1] != proposal):
                raise PermissionError('proposal is not the accepted final proposal')

        if selection.option == 'REPORT_ONLY':
            if selection.approval_ref is not None:
                raise ValueError('report-only cannot consume application approval')
            recommendation = PatchRecommendation(binding=decision.binding,
                decision_request_ref=selection.decision_request_ref,
                result_ref=decision.result_ref, proposal_ref=decision.proposal_ref,
                finding_id=proposal.finding_id if proposal else None,
                status='READY' if result.status == 'DONE' and proposal else 'INCOMPLETE',
                rationale=proposal.draft.rationale if proposal else result.reason,
                recommended_changes=proposal.draft.changes if proposal else (),
                alternatives=proposal.draft.alternatives if proposal else (),
                limits=proposal.draft.limits if proposal else (),
                verification_evidence_refs=tuple(dict.fromkeys(
                    ref for feedback in result.verification_results for ref in feedback.evidence_refs)),
                coverage_gaps=result.coverage_gaps)
            recommendation_ref = self.store.put(workspace_id=workspace_id,
                environment_id=environment_id, kind='patch_recommendation',
                payload=recommendation.model_dump(mode='json'))
            outcome = ApplicationOutcome(decision_request_ref=selection.decision_request_ref,
                option='REPORT_ONLY', status='REPORT_READY', proposal_ref=decision.proposal_ref,
                proposal_digest=decision.proposal_digest, recommendation_ref=recommendation_ref,
                message='Recommendation recorded; no target change was requested or applied.')
            ref = self.store.put(workspace_id=workspace_id, environment_id=environment_id,
                kind='patch_application_outcome', payload=outcome.model_dump(mode='json'))
            return ref, outcome

        if proposal is None or proposal.draft.family == 'GUIDANCE_ONLY' or result.status != 'DONE':
            raise PermissionError('executable accepted proposal required')
        feedback = result.verification_results[-1] if result.verification_results else None
        if (feedback is None or feedback.binding != proposal.binding
            or feedback.proposal_digest != proposal.proposal_digest
            or feedback.verification_environment_kind != 'TWIN'
            or (selection.option == 'APPLY_REAL'
                and feedback.verification_environment_id == proposal.binding.environment_id)
            or not feedback.controls_passed or not feedback.independent_expectations
            or not feedback.evidence_refs or not feedback.results
            or set(feedback.results) != {c.check_id for c in proposal.checks}
            or any(v != 'PASS' for v in feedback.results.values())):
            raise PermissionError('passing independent Twin preverification required')
        if selection.option == 'APPLY_TWIN' and selection.approval_ref is not None:
            raise ValueError('Twin policy is resolved by the gateway')
        if selection.option == 'APPLY_REAL' and selection.approval_ref is None:
            raise PermissionError('exact Real application approval required')
        runner = self.runners[selection.option]
        if runner is None:
            raise RuntimeError('no application runner registered for this environment')

        claimed = self.gateway.begin(selection=selection, decision=decision, proposal=proposal)
        if isinstance(claimed, tuple):
            return claimed  # Durable idempotency record; no second runner call.
        lease = ApplicationLease.model_validate(claimed)
        current = lease.current_snapshot
        expected_before = {c.field: c.before for c in proposal.draft.changes}
        after = dict(current.values)
        for change in proposal.draft.changes:
            after[change.field] = change.after
        authorized = (lease.binding == proposal.binding and lease.proposal_digest == proposal.proposal_digest
            and current.resource == proposal.resource and current.revision == proposal.source_revision
            and current.digest == proposal.base_state_digest
            and current.digest == snapshot_digest(current.resource, current.revision, current.values)
            and current.observed_at.tzinfo is not None
            and current.observed_at <= datetime.now(timezone.utc)
            and feedback.tested_state_digest == snapshot_digest(current.resource, current.revision, after)
            and all(current.values.get(field) == before for field, before in expected_before.items()))
        if selection.option == 'APPLY_REAL':
            approval = lease.approval
            authorized = authorized and bool(approval and approval.approval_ref == selection.approval_ref
                and approval.binding == proposal.binding and approval.proposal_digest == proposal.proposal_digest
                and approval.expires_at.tzinfo and approval.expires_at > datetime.now(timezone.utc))
        else:
            authorized = authorized and lease.twin_policy_authorized
        if not authorized:
            outcome = self._outcome(selection, decision, 'FAILED', 'Current state, policy or exact approval rejected.')
            return self.gateway.finish(lease=lease, selection=selection, outcome=outcome), outcome

        try:
            receipt = ApplicationReceipt.model_validate(runner.apply(
                lease=lease, proposal=proposal, idempotency_key=selection.idempotency_key))
        except Exception:
            # The dispatch may have reached the target. Never blindly retry.
            outcome = self._outcome(selection, decision, 'RECONCILE_REQUIRED',
                'Runner result unknown; inspect target and reconcile the claim before any retry.')
        else:
            valid = (receipt.binding == proposal.binding and receipt.proposal_digest == proposal.proposal_digest
                and receipt.outcome == 'APPLIED' and receipt.observed_values == after
                and bool(receipt.observed_revision) and bool(receipt.evidence_refs)
                and receipt.observed_at.tzinfo is not None
                and current.observed_at <= receipt.observed_at <= datetime.now(timezone.utc))
            if valid:
                outcome = self._outcome(selection, decision, 'APPLIED',
                    'Observed expected state; independent post-change Retest is required.', receipt)
            else:
                outcome = self._outcome(selection, decision, 'RECONCILE_REQUIRED',
                    'Actual target effect is unknown or differs from the proposal; reconcile before retry.', receipt)
        return self.gateway.finish(lease=lease, selection=selection, outcome=outcome), outcome

    @staticmethod
    def _outcome(selection, decision, status, message, receipt=None):
        return ApplicationOutcome(decision_request_ref=selection.decision_request_ref,
            option=selection.option, status=status, proposal_ref=decision.proposal_ref,
            proposal_digest=decision.proposal_digest, receipt=receipt,
            retest_required=status == 'APPLIED', message=message)
