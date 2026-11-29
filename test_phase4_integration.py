"""
Phase 4 Integration Test:
Consolidated Security Report Generation (Agent 06)
"""
import sys
import json
import importlib.util
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone

ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))

# Load Report Agent
report_dir = ROOT_DIR / "06_Report_Agent_Mostafa_Bakry"
sys.path.insert(0, str(report_dir))

from report_agent import SecurityReportAgent
import schemas as rep_schemas

def run_phase4_integration():
    print("=" * 60)
    print("🚀 [PHASE 4 INTEGRATION] Consolidated Report Generation (Agent 06)")
    print("=" * 60)

    run_id = f"RUN-2026-ECU-{uuid4().hex[:6].upper()}"
    now_utc = datetime.now(timezone.utc).isoformat()

    # 1. Run Summary
    run_summary = rep_schemas.RunSummaryRef(
        run_id=run_id,
        version_tag="v2.1-mvb",
        objective="Comprehensive Vulnerability Assessment and Autonomous Remediation on ECU Targets",
        selected_stages=["discovery", "pentesting", "patch", "retest", "reporting"],
        completed_stages=["discovery", "pentesting", "patch", "retest", "reporting"],
        environment="TWIN",
        current_run_state="Completed - All Controls Verified",
        is_partial_run=False
    )

    # 2. Asset & Graph References (from Discovery)
    assets = [
        rep_schemas.AssetGraphRef(
            asset_id="asset-ecu-web",
            asset_type="Web Portal",
            service_name="HTTP/HTTPS Web Service (Apache 2.4.52)",
            relationships=["RUNS_SERVICE: port 80", "RUNS_SERVICE: port 443"],
            source_evidence="nmap_scan_ecu_web_port_80_443"
        ),
        rep_schemas.AssetGraphRef(
            asset_id="asset-ecu-db",
            asset_type="Database",
            service_name="MySQL Database Service",
            relationships=["CONNECTS_TO: asset-ecu-web"],
            source_evidence="nmap_scan_ecu_db_port_3306"
        )
    ]

    # 3. Findings (from Pentesting)
    findings = [
        rep_schemas.FindingRef(
            finding_id="FINDING-2026-001",
            title="SQL Injection in User Authentication Query",
            cve_id="CVE-2024-1234",
            cwe_id="CWE-89",
            technology="Node.js / Express / MySQL",
            version="4.18.2",
            affected_asset="ecu-portal.ecu.edu.eg:443",
            outcome_category="Confirmed",
            supporting_evidence_ref="evidence-sqli-proof-001",
            raw_evidence_snippet="POST /login payload: admin' OR '1'='1 returned 200 OK with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.secret",
            impact_assessment="Full authentication bypass allowing administrative privilege takeover.",
            current_repair_status="VERIFIED_FIX"
        ),
        rep_schemas.FindingRef(
            finding_id="FINDING-2026-002",
            title="Deprecated Insecure TLS 1.0/1.1 Protocols Enabled",
            cve_id="CVE-2015-4000",
            cwe_id="CWE-327",
            technology="Apache / OpenSSL",
            version="2.4.52",
            affected_asset="mail.ecu.edu.eg:443",
            outcome_category="Confirmed",
            supporting_evidence_ref="evidence-tls-handshake-002",
            raw_evidence_snippet="Connected with TLSv1.0 cipher ECDHE-RSA-AES256-SHA; weak ciphers accepted.",
            impact_assessment="Traffic decryption via man-in-the-middle cryptographic downgrade.",
            current_repair_status="TWIN_PREVERIFIED"
        )
    ]

    # 4. Coverage Records
    coverage = [
        rep_schemas.CoverageRecord(
            target_area="ecu-portal.ecu.edu.eg",
            check_type="SQL Injection Probing",
            status="Tested",
            reason="Exhaustive input fuzzing against authentication endpoints completed."
        ),
        rep_schemas.CoverageRecord(
            target_area="mail.ecu.edu.eg:443",
            check_type="TLS Protocol & Cipher Suite Audit",
            status="Tested",
            reason="All SSL/TLS protocol versions actively probed with testssl suite."
        ),
        rep_schemas.CoverageRecord(
            target_area="internal-admin.ecu.edu.eg:8443",
            check_type="Authenticated Administrative API Testing",
            status="Blocked",
            reason="Authentication credentials not provided; out of current authorized test bounds."
        )
    ]

    # 5. Remediation History (from Patch + Retest)
    remediations = [
        rep_schemas.RemediationHistoryRef(
            remediation_id="REM-001",
            finding_id="FINDING-2026-001",
            proposal="Replace raw SQL concatenation with parameterized prepared statements.",
            decision="Approved",
            application_recovery_observation="Deployed safely to container replica; health check 200 OK.",
            retest_result="Verified"
        ),
        rep_schemas.RemediationHistoryRef(
            remediation_id="REM-002",
            finding_id="FINDING-2026-002",
            proposal="Migrate SSLProtocol to '+TLSv1.2 +TLSv1.3'.",
            decision="Approved",
            application_recovery_observation="Applied to Digital Twin replica; health UP.",
            retest_result="Verified"
        )
    ]

    # 6. Event Timeline (Orchestrator Execution Audit)
    events = [
        rep_schemas.EventRef(
            event_id="EVT-01",
            timestamp_utc=now_utc,
            stage="discovery",
            action_recorded="Asset and Service Enumeration",
            result_summary="Identified 2 primary assets and 4 listening services.",
            decision_taken="Approved for pentest stage"
        ),
        rep_schemas.EventRef(
            event_id="EVT-02",
            timestamp_utc=now_utc,
            stage="pentesting",
            action_recorded="Vulnerability Exploit Probing",
            result_summary="Confirmed SQLi and deprecated TLS configuration.",
            decision_taken="Elevated to Patch and Security Memory"
        ),
        rep_schemas.EventRef(
            event_id="EVT-03",
            timestamp_utc=now_utc,
            stage="patch",
            action_recorded="Patch Synthesis and Digital Twin Staging",
            result_summary="Generated proposal digests 86329f58 and 995688d7.",
            decision_taken="Approved for Twin Retest verification"
        ),
        rep_schemas.EventRef(
            event_id="EVT-04",
            timestamp_utc=now_utc,
            stage="retest",
            action_recorded="Independent Verification and Functional Health Validation",
            result_summary="All exploits rejected; functional health confirmed.",
            decision_taken="Passed; Twin gate enforced (NEEDS_REVIEW)"
        )
    ]

    # 7. Report Requirements
    reqs = rep_schemas.ReportRequirements(
        audience="Executive & Technical Security Operations",
        language="English",
        export_format="PDF",
        access_rules="CONFIDENTIAL - INTERNAL AUDIT ONLY",
        redaction_patterns=["secret", "token", "password", "eyj"]
    )

    report_input = rep_schemas.ReportAgentInput(
        run_summary_ref=run_summary,
        inventory_and_graph_refs=assets,
        finding_refs=findings,
        coverage_records=coverage,
        remediation_history_refs=remediations,
        event_refs=events,
        report_requirements=reqs,
        approved_memory_refs=[]
    )

    agent = SecurityReportAgent()
    print("  • Generating consolidated report snapshot and PDF...")
    pdf_filename = f"Security_Report_{run_id}.pdf"
    json_filename = f"Security_Report_{run_id}.json"

    snapshot = agent.build_report_snapshot(report_input)
    agent.export_to_pdf(snapshot, report_input, output_pdf_path=pdf_filename)

    # Save outputs
    with open(json_filename, "w", encoding="utf-8") as f:
        json.dump(snapshot.model_dump(), f, indent=2, ensure_ascii=False)

    print(f"\n[+] Generated Report Artifacts:")
    print(f"  • JSON Report Snapshot: {json_filename} (Size: {Path(json_filename).stat().st_size} bytes)")
    print(f"  • PDF Audit Report: {pdf_filename} (Size: {Path(pdf_filename).stat().st_size} bytes)")

    print(f"\n[+] Report Snapshot Summary:")
    print(f"  • Snapshot ID: {snapshot.snapshot_id}")
    print(f"  • Bound Run ID: {snapshot.bound_run_id} ({snapshot.bound_version})")
    print(f"  • Generated At (GMT+3): {snapshot.generated_at_gmt3}")
    print(f"  • Findings Breakdown:")
    for cat, items in snapshot.findings_summary.items():
        print(f"      - {cat}: {len(items)} finding(s)")
    print(f"  • Coverage Breakdown: {snapshot.coverage_summary.get('status_breakdown')}")
    print(f"  • Evidence Links Generated: {len(snapshot.evidence_links)}")
    print(f"  • Timeline Events Recorded: {len(snapshot.execution_timeline)}")
    print(f"  • Memory Proposals Included: {len(snapshot.memory_proposals)}")
    print(f"  • Review Requirements: {len(snapshot.review_requirements)}")

    print("\n" + "=" * 60)
    print("✅ [PHASE 4 VERIFICATION COMPLETE] Executive & Technical Report Generated!")
    print("=" * 60)

if __name__ == '__main__':
    run_phase4_integration()
