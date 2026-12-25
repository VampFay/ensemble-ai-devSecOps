"""Encryption at rest for sensitive vulnerability data (code diffs, root causes, etc.).

Uses Fernet (AES-128-CBC + HMAC-SHA256) from the `cryptography` library.
In production, set ENSEMBLE_ENCRYPTION_KEY env var to a base64-encoded 32-byte key.
"""
import logging
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)
_fernet: Fernet | None = None
_key_initialized = False
_DEV_KEY_PATH = Path("scratch/.dev_fernet.key")


def _load_or_create_dev_key() -> bytes:
    """Persist a 0600 local dev key so app.py and demo_replay.py share keys across processes."""
    _DEV_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if _DEV_KEY_PATH.exists():
        return _DEV_KEY_PATH.read_bytes().strip()
    key = Fernet.generate_key()
    fd = os.open(_DEV_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def init_key():
    """Load the encryption key from env, or shared local dev key when ENSEMBLE_ALLOW_UNAUTH_LOCAL=1."""
    global _fernet, _key_initialized

    key = os.environ.get("ENSEMBLE_ENCRYPTION_KEY")
    if key:
        raw_key: bytes | str = key
    elif os.environ.get("ENSEMBLE_ALLOW_UNAUTH_LOCAL") == "1":
        logger.warning("ENSEMBLE_ENCRYPTION_KEY not set — using shared local dev key at %s.", _DEV_KEY_PATH)
        raw_key = _load_or_create_dev_key()
    else:
        logger.warning("ENSEMBLE_ENCRYPTION_KEY not set — using ephemeral dev key. NOT FOR PRODUCTION.")
        raw_key = Fernet.generate_key()
    _fernet = Fernet(raw_key)
    _key_initialized = True


def _ensure_key():
    if not _key_initialized:
        init_key()


def encrypt(plaintext: str) -> str:
    """Encrypt a string. Returns base64 ciphertext. Fails closed if encryption fails."""
    if not plaintext:
        return plaintext
    _ensure_key()
    if _fernet is None:
        raise RuntimeError("Encryption key not initialized")
    try:
        return _fernet.encrypt(plaintext.encode()).decode()
    except (TypeError, ValueError) as exc:
        logger.error("Encryption failed: %s", exc)
        raise


def decrypt(ciphertext: str) -> str:
    """Decrypt a string. Returns plaintext for unencrypted legacy values or a safe placeholder on mismatch."""
    if not ciphertext:
        return ciphertext
    _ensure_key()
    if _fernet is None:
        return ciphertext
    if not ciphertext.startswith("gAAAAA"):
        return ciphertext
    try:
        return _fernet.decrypt(ciphertext.encode()).decode()
    except (InvalidToken, ValueError):
        return "[ENCRYPTED — key mismatch]"
