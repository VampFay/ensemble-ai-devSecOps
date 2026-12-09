"""Deterministic unit tests for ensemble_ai.crypto."""

import pytest
from cryptography.fernet import Fernet

import ensemble_ai.crypto as crypto


@pytest.fixture(autouse=True)
def _reset_crypto_state(monkeypatch):
    monkeypatch.delenv("ENSEMBLE_ENCRYPTION_KEY", raising=False)
    crypto._fernet = None
    crypto._key_initialized = False
    yield
    crypto._fernet = None
    crypto._key_initialized = False


def test_fernet_round_trip(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", key)
    crypto.init_key()

    secret = "SELECT * FROM users WHERE id = 1;"
    token = crypto.encrypt(secret)
    assert token != secret
    assert token.startswith("gAAAAA")
    assert crypto.decrypt(token) == secret


def test_ephemeral_dev_key_round_trip():
    crypto.init_key()
    assert crypto._fernet is not None
    assert crypto._key_initialized is True

    token = crypto.encrypt("ephemeral-secret")
    assert token.startswith("gAAAAA")
    assert crypto.decrypt(token) == "ephemeral-secret"


def test_key_mismatch_redaction(monkeypatch):
    key_one = Fernet.generate_key().decode()
    key_two = Fernet.generate_key().decode()

    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", key_one)
    crypto.init_key()
    token = crypto.encrypt("sensitive patch diff")

    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", key_two)
    crypto.init_key()
    assert crypto.decrypt(token) == "[ENCRYPTED — key mismatch]"
    assert crypto.decrypt("gAAAAABcorrupted-token") == "[ENCRYPTED — key mismatch]"
    assert crypto.decrypt("legacy plaintext") == "legacy plaintext"


def test_encrypt_fails_closed(monkeypatch):
    crypto._fernet = None
    crypto._key_initialized = True
    with pytest.raises(RuntimeError, match="not initialized"):
        crypto.encrypt("must-not-return-plaintext")

    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto.init_key()

    class _BrokenFernet:
        def encrypt(self, _data: bytes) -> bytes:
            raise ValueError("forced encryption error")

    monkeypatch.setattr(crypto, "_fernet", _BrokenFernet())
    with pytest.raises(ValueError, match="forced encryption error"):
        crypto.encrypt("must-not-fallback")
