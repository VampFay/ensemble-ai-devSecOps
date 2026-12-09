"""Deterministic tests for demo_replay workflow using an isolated temp workspace."""

import shutil
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

import demo_replay
import ensemble_ai.crypto as crypto
import ensemble_ai.db as db


@pytest.mark.parametrize("scenario_key", ["php", "ssrf", "bola"])
def test_demo_replay_populates_isolated_temp_db(tmp_path, monkeypatch, scenario_key):
    repo_root = Path(__file__).resolve().parent.parent
    shutil.copytree(repo_root / "mock_app", tmp_path / "mock_app")

    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto._fernet = None
    crypto._key_initialized = False

    monkeypatch.setattr(demo_replay, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "scratch" / "state.db"))
    db.invalidate_state_cache()

    demo_replay.replay(scenario_key=scenario_key, delay=0.0, interactive_approval=False)

    db_path = tmp_path / "scratch" / "state.db"
    assert db_path.exists()

    state = db.get_full_state()
    scenario = demo_replay.SCENARIOS[scenario_key]
    assert state["active_agent"] == "RELEASE_MGR"
    assert state["timeline_step"] == 6
    assert state["target_file"] == scenario.target_file
    assert state["deploy_status"] == "DEPLOYED"
    assert state["exploit_status"] == "BLOCKED"
    assert state["patch_status"] == "VERIFIED"
    assert state["confidence"] == 99
    assert state["waf_rule_file"] == scenario.waf_rule_file
    assert len(state["logs"]) == 7  # 6 replay steps + approval request log
    assert (tmp_path / "waf_rules" / scenario.waf_rule_file).exists()

    db.invalidate_state_cache()
