"""Encryption of stored secrets (target integration keys, control tokens, later cloud settings).

Secrets are encrypted with Fernet (AES-128-CBC + HMAC-SHA256, from `cryptography`)
before they reach the database, so a database dump or backup alone does not
reveal them. The key never goes into the database:

1. `CAL_SECRET_KEY` (a Fernet key, urlsafe base64 of 32 bytes), if set; otherwise
2. the key file `CAL_SECRET_KEY_FILE` (default: `.secrets/secret.key` in the
   repository, `/var/lib/cloudattacklab/secret.key` in the backend container,
   which is a Docker volume). It is created with mode 0600 the first time it is
   needed.

Losing the key makes the stored secrets unreadable: the targets must then be
registered again. Nothing here logs a secret or a key.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KEY_FILE = REPO_ROOT / ".secrets" / "secret.key"

_lock = threading.Lock()
_fernet: Optional[Fernet] = None


class SecretStoreError(Exception):
    """The key is missing or invalid, or a stored secret cannot be decrypted. Safe to show."""


def _load_key() -> bytes:
    explicit = os.environ.get("CAL_SECRET_KEY", "").strip()
    if explicit:
        return explicit.encode()
    path = Path(os.environ.get("CAL_SECRET_KEY_FILE", "").strip() or DEFAULT_KEY_FILE)
    if path.is_file():
        return path.read_bytes().strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    # O_EXCL: if two processes race, only one writes; the other reads its key.
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_bytes().strip()
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
    return key


def get_fernet() -> Fernet:
    global _fernet
    with _lock:
        if _fernet is None:
            try:
                _fernet = Fernet(_load_key())
            except (ValueError, TypeError) as exc:
                raise SecretStoreError(
                    "CAL_SECRET_KEY (or the key file) is not a valid Fernet key: "
                    "32 bytes, urlsafe base64-encoded."
                ) from exc
        return _fernet


def reset_cache() -> None:
    """Forget the loaded key (tests, key rotation)."""
    global _fernet
    with _lock:
        _fernet = None


def encrypt(value: str) -> str:
    return get_fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    try:
        return get_fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken:
        raise SecretStoreError(
            "A stored secret cannot be decrypted with the current key. Was CAL_SECRET_KEY or the key file changed? "
            "Register the target again."
        ) from None
