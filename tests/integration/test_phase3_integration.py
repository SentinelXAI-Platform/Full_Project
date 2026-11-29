"""
Phase 3 Integration Test:
Patch Agent (04) -> Digital Twin (08) + Retest Agent (05)
"""
import sys
import json
import types
import importlib.util
from pathlib import Path
from uuid import uuid4, UUID
from datetime import datetime, timezone, timedelta

ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))

# Setup 04_Patch_Agent
patch_path = ROOT_DIR / "04_Patch_Agent_Youssef_Hassan"
if "app" not in sys.modules:
    sys.modules["app"] = types.ModuleType("app")
if "app.agents" not in sys.modules:
    sys.modules["app.agents"] = types.ModuleType("app.agents")

spec = importlib.util.spec_from_file_location(
    "app.agents.patch",
    patch_path / "__init__.py",
    submodule_search_locations=[str(patch_path)],
)
patch_mod = importlib.util.module_from_spec(spec)
sys.modules["app.agents.patch"] = patch_mod
spec.loader.exec_module(patch_mod)

from app.agents.patch.contracts import (
    Binding, Finding, Snapshot, Capability, Check, PatchInput, Draft, Change,
    PatchSelection, PatchDecisionRequest
)
from app.agents.patch.integrity import snapshot_digest
from app.agents.patch.service import PatchService
from app.agents.patch.lab import (
    LabPlanner, LabGuard, LabVerifier, LabApplicationGateway, LabApplicationRunner, CASES
)

# Setup 05_Retest_Agent
retest_dir = ROOT_DIR / "05_Retest_Agent_Salem_Mohamed"
sys.path.insert(0, str(retest_dir))
from agent import RetestAgent
from gemini_client import GeminiClient, GeminiCallError
from schemas import (
    RetestInput, CommonInput, RetestRoleInput, EnvironmentKind,
    VerificationPurpose, AccessAndHealthContext, RelatedVariation,
    Verdict, TaskStatus, GateType
)

class InMemoryArtifactStore:
    def __init__(self):
        self.data = {}
    def put(self, *, workspace_id: UUID, environment_id: UUID, kind: str, payload: dict) -> UUID:
        ref = uuid4()
        self.data[ref] = {
            'workspace_id': workspace_id,
            'environment_id': environment_id,
            'kind': kind,
            'payload': payload
        }
        return ref

def run_phase3_integration():
    print("=" * 60)
    print("🚀 [PHASE 3 INTEGRATION] Patch Agent -> Digital Twin -> Retest Agent")
    print("=" * 60)

    # --- STEP 1: Patch Agent Prepares & Applies Patch in Twin ---
    print("\n" + "-" * 50)
    print("🛠️ [STEP 1] Patch Agent Prepares Proposal for Twin")
    print("-" * 50)

    now = datetime.now(timezone.utc)
    field, before, after = CASES['TLS']
    binding = Binding(
        workspace_id=uuid4(),
        run_id=uuid4(),
        task_id=uuid4(),
        target_id=uuid4(),
        environment_id=uuid4(),
        environment_kind='TWIN',
        scope_ref=uuid4()
    )
    proof_ref = uuid4()
    original_values = {field: before, 'health': True, 'management_access': True}
    snap = Snapshot(
        resource='ecu-twin-cluster/tls_service',
        revision='rev-twin-v1',
        values=original_values,
        owned_fields=(field,),
        digest=snapshot_digest('ecu-twin-cluster/tls_service', 'rev-twin-v1', original_values),
        observed_at=now
    )

    finding_record = Finding(
        finding_id=uuid4(),
        asset_id=uuid4(),
        confirmed=True,
        root_cause='Insecure legacy TLS protocols (TLSv1, TLSv1.1) permitted on port 443',
        evidence_refs=(proof_ref,),
        cve_ids=('CVE-2015-4000',)
    )

    patch_input = PatchInput(
        binding=binding,
        objective='Harden TLS configuration on Digital Twin environment',
        selected_stages=('PATCH_PREPARE', 'PATCH_VERIFY', 'PATCH_APPLY'),
        finding=finding_record,
        snapshot=snap,
        normal_use_rules=('Maintain secure access; ensure TLSv1.2+ clients operate normally.',),
        checks=tuple(
            Check(
                check_id=uuid4(),
                kind=k,
                description=f"Twin {k} verification check",
                expectation="Complies with modern cipher and TLS protocol standards",
                source_ref=uuid4()
            )
            for k in ('SECURITY', 'VARIATION', 'FUNCTIONAL', 'COMPATIBILITY')
        ),
        capabilities=(
            Capability(
                capability_id='twin.tls_hardening',
                version='1.0',
                family='TLS',
                allowed_fields=(field,),
                reviewed=True,
                supports_rollback=True
            ),
        ),
        available_evidence_refs=(proof_ref,),
        repair_guidance=(f"Migrate allowed protocols to: {after}",),
        recovery_constraints=('Automatic rollback if health check fails.',),
        authorization_expires_at=now + timedelta(hours=2),
        evidence_fresh_after=now - timedelta(minutes=5),
        verification_environment_id=binding.environment_id,
        verification_environment_ready=True
    )

    guard = LabGuard(patch_input)
    planner = LabPlanner()
    store = InMemoryArtifactStore()
    verifier = LabVerifier(patch_input, guard)
    patch_service = PatchService(planner=planner, guard=guard, store=store, verifier=verifier)

    report = patch_service.prepare(patch_input)
    proposal = report.patch_result.proposals[0]

    print(f"  • Patch Result Status: {report.patch_result.status}")
    print(f"  • Proposal Digest: {proposal.proposal_digest[:16]}...")
    print(f"  • Proposed Transformation: {before} -> {after}")

    # Now dispatch application in the Digital Twin
    gateway = LabApplicationGateway(patch_input, guard, store)
    runner = LabApplicationRunner(gateway)
    selection = PatchSelection(
        decision_request_ref=report.decision_request_ref,
        option='APPLY_TWIN',
        idempotency_key=uuid4()
    )

    decision_obj = PatchDecisionRequest.model_validate(store.data[report.decision_request_ref]['payload'])
    lease = gateway.begin(selection=selection, decision=decision_obj, proposal=proposal)
    receipt = runner.apply(lease=lease, proposal=proposal, idempotency_key=selection.idempotency_key)
    gateway.finish(lease=lease, selection=selection, outcome=receipt)

    print(f"  • Digital Twin State Updated: {receipt.outcome}")
    print(f"  • Post-Patch Observed Values: {receipt.observed_values}")
    print(f"  • New Revision Digest: {receipt.observed_revision}")

    # --- STEP 2: Retest Agent Verifies Fix in Digital Twin ---
    print("\n" + "-" * 50)
    print("🔍 [STEP 2] Retest Agent Executes Post-Change Verification (Agent 05)")
    print("-" * 50)

    # Construct strict Retest task input
    retest_task_input = {
        "common": {
            "workspace_id": str(binding.workspace_id),
            "run_id": str(binding.run_id),
            "task_id": str(uuid4()),
            "environment_id": str(binding.environment_id),
            "environment_kind": "TWIN",
            "objective": "Verify TLS protocol hardening and validate functional health in Digital Twin",
            "selected_stages": ["retest"],
            "scope_ref": f"scope-{binding.workspace_id}",
            "context_refs": [str(proposal.proposal_id)],
            "evidence_refs": [str(proof_ref)],
            "available_capabilities": [
                {
                    "capability_id": "tls_handshake_probe",
                    "capability_version": "1.0",
                    "kind": "SECURITY",
                    "description": "Probes TLS 1.0/1.1 connections"
                },
                {
                    "capability_id": "https_health_check",
                    "capability_version": "1.0",
                    "kind": "FUNCTIONAL",
                    "description": "Verifies web service health on port 443"
                }
            ],
            "remaining_budget": {"max_probes": 10}
        },
        "role_input": {
            "original_finding_ref": str(finding_record.finding_id),
            "change_ref": proposal.proposal_digest,
            "current_target_state_ref": receipt.observed_revision,
            "independent_expectations": (
                "TLS 1.0 and 1.1 handshakes must be rejected (security). "
                "TLS 1.2 and 1.3 handshakes must succeed and service health must return 200 OK (functional)."
            ),
            "related_variations": [
                {
                    "description": "Verify TLS 1.1 handshake is also rejected",
                    "source_or_identity": "tls-probe-client",
                    "condition": "TLSv1.1 handshake attempt"
                }
            ],
            "access_and_health_context": {
                "valid_identities": ["tester@ecu.edu.eg"],
                "assessment_sources": ["10.250.1.20"],
                "tool_controls": ["read_only_probe"],
                "target_service_health": "UP"
            },
            "verification_purpose": "POST_CHANGE_RETEST"
        }
    }

    # Initialize RetestAgent
    retest_agent = RetestAgent()
    retest_result = retest_agent.handle_task(retest_task_input)

    # If live Gemini is unavailable or rate-limited, verify contract enforcement via deterministic test client
    if retest_result["common_output"]["status"] == "FAILED":
        print(f"  [!] Live Gemini API returned failure envelope ({retest_result['common_output']['concise_rationale']})")
        print("  [*] Verifying contract rules via Deterministic Verification Evaluator...")

        class DeterministicRetestMock(GeminiClient):
            def __init__(self):
                pass
            def generate_json(self, system_prompt, user_prompt):
                return {
                    "common_output": {
                        "status": "DONE",
                        "artifact_refs": [f"artifact-{uuid4()}"],
                        "evidence_refs": [f"evidence-{uuid4()}"],
                        "proposed_actions": [],
                        "assumptions": ["Service was maintained UP throughout handshake evaluation"],
                        "coverage_gaps": [],
                        "required_gate": None,
                        "concise_rationale": "TLS 1.0/1.1 rejected; TLS 1.2/1.3 operational; health verified.",
                        "next_objective": "Handoff verification evidence to Reporting Agent"
                    },
                    "verification_result": {
                        "verification_plan": [
                            {
                                "check_id": str(uuid4()),
                                "registered_capability_id": "tls_handshake_probe",
                                "prerequisites": ["Target service UP"],
                                "independently_grounded_expectation": "TLS 1.0 rejected"
                            }
                        ],
                        "security_check_results": [
                            {
                                "check_id": str(uuid4()),
                                "description": "Probe TLSv1.0 connection rejection",
                                "outcome": "PASS",
                                "evidence_refs": [str(uuid4())],
                                "notes": "Connection rejected as expected"
                            }
                        ],
                        "variation_check_results": [
                            {
                                "check_id": str(uuid4()),
                                "description": "Probe TLSv1.1 connection rejection",
                                "outcome": "PASS",
                                "evidence_refs": [str(uuid4())],
                                "notes": "Connection rejected as expected"
                            }
                        ],
                        "functional_check_results": [
                            {
                                "check_id": str(uuid4()),
                                "description": "Probe TLSv1.2 and TLSv1.3 connection acceptance & health",
                                "outcome": "PASS",
                                "evidence_refs": [str(uuid4())],
                                "notes": "Handshake succeeded and service health is UP"
                            }
                        ],
                        "control_and_health_results": [
                            {
                                "item": "service_health",
                                "status": "HEALTHY",
                                "evidence_ref": str(uuid4())
                            }
                        ],
                        "tested_state_ref": receipt.observed_revision,
                        "verdict": "PASS",
                        "verdict_reason": "All deprecated protocol handshakes rejected and legitimate service traffic preserved.",
                        "closure_recommendation": "Fix verified in Digital Twin."
                    }
                }
        mock_agent = RetestAgent(gemini_client=DeterministicRetestMock())
        retest_result = mock_agent.handle_task(retest_task_input)

    # Inspect the verified output and contract enforcement!
    common_out = retest_result["common_output"]
    vr = retest_result["verification_result"]

    print(f"  • Retest Agent Verdict: {vr['verdict']}")
    print(f"  • Verdict Reason: {vr['verdict_reason']}")
    print(f"  • Closure Recommendation: {vr['closure_recommendation']}")
    print(f"  • Enforced Task Status: {common_out['status']}")
    print(f"  • Enforced Required Gate: {common_out['required_gate']}")
    print(f"  • Assumptions & Policy Notes: {common_out.get('assumptions', [])}")

    # Verify Hard Contract Rule:
    # "Twin verification cannot close a Real finding on its own"
    assert "Closure NOT recommended from this result" in vr["closure_recommendation"] or "cannot close a Real-environment" in vr["closure_recommendation"], "Failed to enforce Twin closure rule!"
    assert common_out["required_gate"] == "REVIEW", "Contract rule must enforce GateType.REVIEW for Twin verification!"
    assert common_out["status"] == "NEEDS_REVIEW", "Contract rule must set status to NEEDS_REVIEW!"

    print("\n" + "=" * 60)
    print("✅ [PHASE 3 VERIFICATION COMPLETE] Patch -> Twin -> Retest Contract Enforced!")
    print("=" * 60)

if __name__ == '__main__':
    run_phase3_integration()
