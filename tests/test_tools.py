"""Security and correctness tests for ensemble_ai/tools.py."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

import ensemble_ai.crypto as crypto
import ensemble_ai.db as db
from ensemble_ai import tools, workflow


@pytest.fixture()
def isolated_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ENSEMBLE_SIGNING_KEY", "unit-test-signing-key")
    monkeypatch.delenv("ENSEMBLE_ALLOW_UNAUTH_LOCAL", raising=False)
    crypto._fernet = None
    crypto._key_initialized = False
    crypto.init_key()
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "scratch" / "state.db"))
    db.invalidate_state_cache()
    db.init_db()
    return tmp_path


def test_path_traversal_blocked_across_all_file_tools(isolated_workspace: Path) -> None:
    traversal = "../outside_secret.py"

    assert "Access denied" in asyncio.run(tools.read_file_tool(tools.ReadFileInput(path=traversal)))
    assert "Access denied" in asyncio.run(
        tools.replace_lines_tool(
            tools.ReplaceLinesInput(path=traversal, start_line=1, end_line=1, new_code="x = 1")
        )
    )
    assert "Access denied" in asyncio.run(tools.run_syntax_check_tool(tools.RunSyntaxCheckInput(path=traversal)))
    assert "Access denied" in asyncio.run(tools.run_sast_scan_tool(tools.RunSastScanInput(path=traversal)))


def test_symlink_escape_blocked(isolated_workspace: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    outside_dir = tmp_path_factory.mktemp("outside")
    secret_file = outside_dir / "secret.py"
    secret_file.write_text("SECRET = 'top-secret'\n", encoding="utf-8")

    link = isolated_workspace / "escape_link.py"
    link.symlink_to(secret_file)

    assert "Access denied" in asyncio.run(tools.read_file_tool(tools.ReadFileInput(path="escape_link.py")))
    assert "Access denied" in asyncio.run(tools.run_syntax_check_tool(tools.RunSyntaxCheckInput(path="escape_link.py")))


def test_detached_hmac_matches_saved_report_bytes(isolated_workspace: Path) -> None:
    result = asyncio.run(
        tools.generate_compliance_report_tool(
            tools.GenerateComplianceReportInput(
                vulnerability_class="SSRF",
                root_cause="Unvalidated URL fetch",
                fix_applied="Added DNS + IP CIDR validation",
                exploit_before="169.254.169.254 reachable",
                exploit_after="HTTP 400 blocked",
                sast_result="0 findings",
                waf_rule_file="02_block_metadata_ssrf.conf",
            )
        )
    )
    assert "Compliance report generated" in result

    report_path = isolated_workspace / "reports" / "compliance_report_ssrf.md"
    sig_path = isolated_workspace / "reports" / "compliance_report_ssrf.md.sig"
    assert report_path.exists()
    assert sig_path.exists()

    expected_sig = hmac.new(b"unit-test-signing-key", report_path.read_bytes(), hashlib.sha256).hexdigest()
    assert sig_path.read_text(encoding="utf-8").strip() == expected_sig
    assert "__HMAC_PLACEHOLDER__" not in report_path.read_text(encoding="utf-8")


def test_compliance_report_fails_closed_without_signing_key(
    isolated_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ENSEMBLE_SIGNING_KEY", raising=False)
    monkeypatch.delenv("ENSEMBLE_ALLOW_UNAUTH_LOCAL", raising=False)

    result = asyncio.run(
        tools.generate_compliance_report_tool(
            tools.GenerateComplianceReportInput(
                vulnerability_class="BOLA",
                root_cause="Missing owner check",
                fix_applied="Added owner check",
                exploit_before="200 OK",
                exploit_after="403 Forbidden",
                sast_result="0 findings",
                waf_rule_file="03_block_bola.conf",
            )
        )
    )
    assert "Error generating compliance report" in result


def test_waf_rule_respects_human_approval_gate(isolated_workspace: Path) -> None:
    res_before = asyncio.run(
        tools.generate_waf_rule_tool(
            tools.GenerateWafRuleInput(
                rule_content="SecRule ARGS \"@rx test\" \"id:1,phase:2,deny\"",
                filename="01_test.conf",
                vulnerability_blocked="SQLi",
            )
        )
    )
    assert "PENDING_APPROVAL" in res_before
    assert db.get_full_state()["deploy_status"] == "PENDING_APPROVAL"

    workflow.approve_deployment(actor="security-lead", details="Approved in test")

    res_after = asyncio.run(
        tools.generate_waf_rule_tool(
            tools.GenerateWafRuleInput(
                rule_content="SecRule ARGS \"@rx test\" \"id:1,phase:2,deny\"",
                filename="01_test.conf",
                vulnerability_blocked="SQLi",
            )
        )
    )
    assert "DEPLOYED" in res_after
    assert db.get_full_state()["deploy_status"] == "DEPLOYED"


def test_exploit_runner_cleans_up_scratch_files(isolated_workspace: Path) -> None:
    output = asyncio.run(
        tools.write_and_run_exploit_tool(
            tools.WriteAndRunExploitInput(
                code="print('exploit ok')",
                language="python",
                vulnerability_class="TestVuln",
            )
        )
    )
    assert "exploit ok" in output
    leftovers = list((isolated_workspace / "scratch").glob("exploit_*.py"))
    assert leftovers == []
