"""Handoff facade. Persistence remains a trusted service, not a model capability."""
from typing import Protocol
from uuid import UUID
from .agent import run_patch, proposed_state_digest
from .contracts import PatchInput, ExecutionReport, AgentResultEnvelope, PatchDecisionRequest


class ArtifactStore(Protocol):
    def put(self, *, workspace_id: UUID, environment_id: UUID, kind: str, payload: dict) -> UUID:
        """Assign and persist an immutable artifact; reject cross-tenant references."""
        ...


class PatchService:
    def __init__(self, *, planner, guard, store: ArtifactStore, verifier=None, researcher=None):
        self.planner, self.guard, self.store, self.verifier, self.researcher = planner, guard, store, verifier, researcher

    def prepare(self, request: PatchInput) -> ExecutionReport:
        # Entry point is internal; resolve PatchInput through authorized services,
        # never trust browser-supplied confirmed/reviewed flags or evidence IDs.
        result = run_patch(request, self.planner, self.verifier, guard=self.guard, researcher=self.researcher)
        binding = request.binding
        refs = []
        def save(kind, payload):
            ref = self.store.put(workspace_id=binding.workspace_id,
                environment_id=binding.environment_id, kind=kind, payload=payload)
            if not isinstance(ref, UUID):
                raise ValueError('artifact store must return assigned UUID')
            refs.append(str(ref))
            return ref
        if result.research:
            save('patch_research', result.research.model_dump(mode='json'))
        proposal_refs = {}
        for proposal in result.proposals:
            proposal_refs[proposal.proposal_digest] = save('patch_proposal', proposal.model_dump(mode='json'))
        for verification in result.verification_results:
            # Store Twin evidence in its actual environment, never relabel as Real.
            ref = self.store.put(workspace_id=binding.workspace_id,
                environment_id=verification.verification_environment_id,
                kind='patch_verification', payload=verification.model_dump(mode='json'))
            if not isinstance(ref, UUID):
                raise ValueError('artifact store must return assigned UUID')
            refs.append(str(ref))
        result_ref = save('patch_result', result.model_dump(mode='json'))
        selected = result.proposals[-1] if result.proposals else None
        ready = bool(selected and selected.draft.family != 'GUIDANCE_ONLY'
                     and 'PATCH_APPLY' in request.selected_stages
                     and result.status == 'DONE' and result.verification_results
                     and result.verification_results[-1].proposal_digest == selected.proposal_digest
                     and result.verification_results[-1].controls_passed
                     and result.verification_results[-1].verification_environment_kind == 'TWIN'
                     and (binding.environment_kind != 'REAL' or
                          result.verification_results[-1].verification_environment_id != binding.environment_id)
                     and result.verification_results[-1].tested_state_digest == proposed_state_digest(request, selected)
                     and result.verification_results[-1].results
                     and all(v == 'PASS' for v in result.verification_results[-1].results.values()))
        options = ('REPORT_ONLY', 'APPLY_REAL' if binding.environment_kind == 'REAL' else 'APPLY_TWIN') if ready else ('REPORT_ONLY',)
        decision = PatchDecisionRequest(binding=binding, selected_stages=request.selected_stages,
            result_ref=result_ref,
            proposal_ref=proposal_refs.get(selected.proposal_digest) if selected else None,
            proposal_digest=selected.proposal_digest if selected else None,
            question='Would you like a recommendation report, or to apply this preverified patch proposal?' if ready
                     else 'View the recommendation report and outstanding requirements?', options=options)
        decision_ref = save('patch_decision_request', decision.model_dump(mode='json'))
        evidence = {str(x) for x in request.finding.evidence_refs}
        for verification in result.verification_results:
            evidence.update(str(x) for x in verification.evidence_refs)
        call_ref = self.store.put(workspace_id=binding.workspace_id, environment_id=binding.environment_id,
            kind='model_call', payload={'gateway_call_id': str(getattr(self.planner, 'last_call_id', None) or ''),
            'planner': type(self.planner).__name__,
            'status': 'RECORDED' if getattr(self.planner, 'last_call_id', None) else 'NOT_CALLED_OR_NOT_AUDITED',
            'task_id': str(binding.task_id)})
        if not isinstance(call_ref, UUID):
            raise ValueError('artifact store must return assigned UUID')
        envelope = {
            'schema_version': 'agentic-v1', 'workspace_id': str(binding.workspace_id),
            'run_id': str(binding.run_id), 'environment_id': str(binding.environment_id),
            'agent_id': 'A04', 'model_call_id': str(call_ref),
            'status': result.status, 'artifact_refs': refs, 'proposed_actions': [],
            'evidence_refs': sorted(evidence), 'assumptions': [],
            'coverage_gaps': list(result.coverage_gaps), 'required_gate': result.required_gate,
            'concise_rationale': result.reason, 'next_objective': result.next_objective,
        }
        # Execution plans are artifacts, not an automatic PATCH_APPLY dispatch.
        return ExecutionReport(agent_result=AgentResultEnvelope.model_validate(envelope).model_dump(mode='json'),
            result_ref=result_ref, decision_request_ref=decision_ref, patch_result=result)
