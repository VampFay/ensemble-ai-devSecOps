"""Deterministic unit tests for database, workflow transitions, and CVE enrichment."""

import pytest
from cryptography.fernet import Fernet

import ensemble_ai.crypto as crypto
import ensemble_ai.db as db
from ensemble_ai import workflow
from ensemble_ai.cve_mapping import enrich_finding


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto._fernet = None
    crypto._key_initialized = False
    crypto.init_key()

    db_file = tmp_path / "scratch" / "state.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.invalidate_state_cache()
    db.init_db()
    yield db_file
    db.invalidate_state_cache()


def test_db_init_and_initial_state(isolated_db):
    assert isolated_db.exists()
    state = db.get_full_state()
    assert state["active_agent"] == "IDLE"
    assert state["timeline_step"] == 0
    assert state["deploy_status"] == "PENDING"
    assert state["metrics"]["critical"] == 0
    assert state["metrics"]["success_rate"] == "N/A"
    assert state["logs"] == []


def test_vulnerability_deduplication(isolated_db):
    first_id = db.create_vulnerability("mock_app/cloud_python/invoice_service.py", "SSRF", "CWE-918", 9.1)
    second_id = db.create_vulnerability("mock_app/cloud_python/invoice_service.py", "SSRF-dup", "CWE-918", 9.1)
    third_id = db.create_vulnerability("mock_app/regulated_node/patient_api.js", "BOLA", "CWE-639", 8.1)

    assert first_id is not None
    assert second_id == first_id
    assert third_id != first_id

    vulns = db.list_vulnerabilities()
    assert len(vulns) == 2


def test_audit_log_and_approval_transitions(isolated_db):
    msg = workflow.request_approval("SSRF", "02_block_metadata_ssrf.conf", "Block metadata endpoint")
    assert "Approval requested" in msg
    approved, status = workflow.get_approval_status()
    assert approved == 0
    assert status == "AWAITING_APPROVAL"

    workflow.approve_deployment(actor="security-lead", details="Approved in test")
    approved, status = workflow.get_approval_status()
    assert approved == 1
    assert status == "DEPLOYED"

    workflow.reject_deployment(actor="security-lead", details="Rejected in test")
    approved, status = workflow.get_approval_status()
    assert approved == 0
    assert status == "REJECTED"

    entries = db.get_audit_log(limit=10)
    actions = [entry["action"] for entry in entries]
    assert "rejected_deployment" in actions
    assert "approved_deployment" in actions
    assert "approval_requested" in actions


def test_workflow_state_transitions_and_cycle_metrics(isolated_db):
    workflow.update_state(
        "TRIAGE",
        "Identified SSRF",
        "INFO",
        step=1,
        target_file="mock_app/cloud_python/invoice_service.py",
        code_before="req = urllib.request.Request(target_url)",
        signature_type="ZERO-DAY (SSRF)",
    )
    workflow.update_state(
        "DEVELOPER",
        "Patched SSRF",
        "PATCHING",
        step=3,
        code_after="validate_url(target_url)",
        patch_status="APPLIED",
        root_cause="Missing URL allowlist",
        fix_applied="Added scheme and host validation",
        security_impact="Blocks metadata SSRF",
    )
    workflow.update_state(
        "RELEASE_MGR",
        "Deployed WAF rule",
        "SECURED",
        step=6,
        waf_rule_file="02_block_metadata_ssrf.conf",
        deploy_status="DEPLOYED",
        confidence=workflow.compute_confidence(sast_clean=True, exploit_verified=True, patch_applied=True),
    )

    state = db.get_full_state()
    assert state["active_agent"] == "RELEASE_MGR"
    assert state["timeline_step"] == 6
    assert state["confidence"] == 99
    assert state["code_before"] == "req = urllib.request.Request(target_url)"
    assert state["code_after"] == "validate_url(target_url)"
    assert state["metrics"]["critical"] == 1
    assert state["metrics"]["success_rate"] == "1/1 (100%)"
    assert len(state["logs"]) == 3


def test_cve_mapping_enrich_finding():
    ssrf = enrich_finding("SSRF")
    assert ssrf["cwe_id"] == "CWE-918"
    assert ssrf["severity"] == "CRITICAL"

    php = enrich_finding("python.php.security.php object injection")
    assert php["cwe_id"] == "CWE-502"

    unknown = enrich_finding("unmapped-custom-finding")
    assert unknown["cwe_id"] == "CWE-Unknown"
    assert unknown["cvss"] == 0.0

    empty = enrich_finding("")
    assert empty["cwe_id"] == "CWE-Unknown"
