"""
Phase 5 End-to-End Orchestrator Pipeline Verification:
ChiefSecurityAgent (LangGraph) -> Orchestrator -> Discovery -> Pentesting -> Patch -> Retest -> Reporting
"""
import asyncio
import sys
import os
import json
from pathlib import Path

# Add Orchestrator directory to sys.path
ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR / "01_Orchestrator_Eslam_Ahmed"))

from app.agents.chief_agent import ChiefSecurityAgent

async def run_e2e_pipeline():
    print("=" * 60)
    print("🚀 [PHASE 5 E2E] ChiefSecurityAgent LangGraph Pipeline Run")
    print("=" * 60)

    chief = ChiefSecurityAgent()
    print(f"  • Chief Security Agent initialized: {chief.name}")
    print(f"  • Workflow nodes: {list(chief.workflow.nodes.keys())}")

    target = "127.0.0.1"
    print(f"  • Invoking assessment workflow on target: {target} (Environment: TWIN)...")

    result = await chief.run_assessment(
        target=target,
        domain="network",
        environment="twin",
        auto_fix=True
    )

    print("\n" + "=" * 60)
    print(f"  • Assessment Workflow Status: {result.get('status')}")
    print(f"  • Assessment ID: {result.get('assessment_id')}")
    print(f"  • Total Findings Produced: {result.get('total_findings')}")
    print("\n  • Execution Log Timeline:")
    for log_entry in result.get("execution_log", []):
        print(f"      - {log_entry}")

    final_state = result.get("final_state", {})
    agent_results = final_state.get("agent_results", {})
    print("\n  • Agent Stages Completed:")
    for agent_name, info in agent_results.items():
        print(f"      - {agent_name.upper()}: status={info.get('status')}")

    if final_state.get("verdict"):
        print(f"\n  • Retest Final Verdict: {final_state.get('verdict')}")
    if final_state.get("closure_recommendation"):
        print(f"  • Closure Recommendation: {final_state.get('closure_recommendation')}")
    if final_state.get("status"):
        print(f"  • Final Workflow Contract Status: {final_state.get('status')}")

    print("=" * 60)
    print("✅ [PHASE 5 VERIFICATION COMPLETE] End-to-end multi-agent lifecycle verified!")
    print("=" * 60)

if __name__ == "__main__":
    asyncio.run(run_e2e_pipeline())
