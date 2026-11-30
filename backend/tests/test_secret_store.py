"""Target secrets are encrypted at rest with a key kept outside the database."""
import os
import stat

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text

from app import secret_store
from app.models import Lab, Target
from app.secret_store import SecretStoreError, decrypt, encrypt

KEY = "integration-key-for-tests-0123456789abcdef"


@pytest.fixture
def fresh_key(monkeypatch):
    """Use a new key for one test, then go back to the suite's key."""
    def use(key=None, key_file=None):
        if key is None:
            monkeypatch.delenv("CAL_SECRET_KEY", raising=False)
        else:
            monkeypatch.setenv("CAL_SECRET_KEY", key)
        if key_file is not None:
            monkeypatch.setenv("CAL_SECRET_KEY_FILE", str(key_file))
        secret_store.reset_cache()
    yield use
    monkeypatch.undo()
    secret_store.reset_cache()


def test_round_trip_and_no_plain_text():
    token = encrypt(KEY)
    assert KEY not in token
    assert decrypt(token) == KEY
    assert encrypt(KEY) != token  # a fresh IV every time


def test_another_key_cannot_decrypt(fresh_key):
    token = encrypt(KEY)
    fresh_key(Fernet.generate_key().decode())
    with pytest.raises(SecretStoreError, match="cannot be decrypted"):
        decrypt(token)


def test_an_invalid_key_is_reported(fresh_key):
    fresh_key("not-a-fernet-key")
    with pytest.raises(SecretStoreError, match="not a valid Fernet key"):
        encrypt("x")


def test_the_key_file_is_created_once_and_private(fresh_key, tmp_path):
    key_file = tmp_path / "keys" / "secret.key"
    fresh_key(None, key_file)
    token = encrypt(KEY)
    assert key_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    first = key_file.read_bytes()
    secret_store.reset_cache()
    assert decrypt(token) == KEY  # the same key is read back, not replaced
    assert key_file.read_bytes() == first


def test_target_secrets_are_stored_encrypted(db):
    lab = Lab(name="t (external)", target="t", environment="external")
    target = Target(name="t", kind="shopcloud", base_url="http://127.0.0.1:8090", resolved_ip="127.0.0.1",
                    port=8090, lab=lab, integration_key=KEY, control_token="control-token-123")
    db.add_all([lab, target])
    db.commit()
    stored = " ".join(row[0] for row in db.execute(text("SELECT ciphertext FROM target_secrets")))
    assert KEY not in stored and "control-token-123" not in stored
    db.expire_all()
    again = db.get(Target, target.id)
    assert again.integration_key == KEY and again.control_token == "control-token-123"
    again.integration_key = "another-key-for-tests-0123456789abcdef"
    db.commit()
    assert len(again.secrets) == 2  # replaced in place, not added
