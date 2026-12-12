"""Suspending a test account through the lab control API (docs/shopcloud-interface.md, section 4)."""
import sqlite3

from conftest import LAB, login, token_for
from shop.db import Database
from shop.main import create_app


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_account_state_starts_enabled(client):
    response = client.get("/lab/accounts/lab_restricted", headers=LAB)
    assert response.status_code == 200
    assert response.json() == {"username": "lab_restricted", "role": "restricted", "disabled": False,
                               "active_sessions": 0}


def test_disable_revokes_sessions_and_refuses_logins_whatever_the_password(client):
    token = token_for(client, "lab_restricted", "lab-restricted-pass")
    assert client.get("/lab/accounts/lab_restricted", headers=LAB).json()["active_sessions"] == 1

    response = client.post("/lab/accounts/lab_restricted/disable", headers=LAB)
    assert response.status_code == 200
    assert response.json() == {"username": "lab_restricted", "role": "restricted", "disabled": True,
                               "active_sessions": 0, "sessions_revoked": 1}

    # The old token no longer works, and neither the right nor a wrong password logs in.
    assert client.get("/api/orders", headers=bearer(token)).status_code == 401
    for password in ("lab-restricted-pass", "wrong"):
        refused = login(client, "lab_restricted", password)
        assert refused.status_code == 403 and refused.json() == {"error": "account_disabled"}
    # The other account is untouched.
    assert login(client).status_code == 200


def test_enable_restores_logins(client):
    client.post("/lab/accounts/lab_restricted/disable", headers=LAB)
    response = client.post("/lab/accounts/lab_restricted/enable", headers=LAB)
    assert response.status_code == 200 and response.json()["disabled"] is False
    assert login(client, "lab_restricted", "lab-restricted-pass").status_code == 200
    assert login(client, "lab_restricted", "wrong").status_code == 401


def test_lab_reset_enables_every_account(client):
    client.post("/lab/accounts/lab_user/disable", headers=LAB)
    assert client.post("/lab/reset", headers=LAB).status_code == 200
    assert client.get("/lab/accounts/lab_user", headers=LAB).json()["disabled"] is False
    assert login(client).status_code == 200


def test_account_control_needs_the_lab_token(client):
    for method, path in (("get", "/lab/accounts/lab_user"), ("post", "/lab/accounts/lab_user/disable"),
                         ("post", "/lab/accounts/lab_user/enable")):
        for headers in ({}, {"X-Lab-Token": "wrong"}):
            response = getattr(client, method)(path, headers=headers)
            assert response.status_code == 403 and response.json() == {"error": "forbidden"}
    assert login(client).status_code == 200  # nothing changed


def test_only_seeded_test_accounts_can_be_controlled(client):
    for path in ("/lab/accounts/admin", "/lab/accounts/nobody/disable", "/lab/accounts/lab_user%27--/disable"):
        method = client.post if path.endswith("/disable") else client.get
        response = method(path, headers=LAB)
        assert response.status_code == 404 and response.json() == {"error": "not_a_test_account"}


def test_account_changes_are_logged_without_secrets(client, logs):
    client.post("/lab/accounts/lab_restricted/disable", headers=LAB)
    login(client, "lab_restricted", "lab-restricted-pass")
    client.post("/lab/accounts/lab_restricted/enable", headers=LAB)
    records = logs()
    events = [(r["event"], r["status"], r["username"]) for r in records]
    assert events == [
        ("account_disabled", 200, "lab_restricted"),
        ("login_account_disabled", 403, "lab_restricted"),
        ("account_enabled", 200, "lab_restricted"),
    ]
    text = "\n".join(str(r) for r in records)
    assert "lab-restricted-pass" not in text and LAB["X-Lab-Token"] not in text


def test_an_existing_database_without_the_column_is_upgraded(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE products (id INTEGER PRIMARY KEY, sku TEXT NOT NULL UNIQUE, name TEXT NOT NULL,"
        " description TEXT NOT NULL, price_cents INTEGER NOT NULL, stock INTEGER NOT NULL);"
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,"
        " role TEXT NOT NULL);"
        "INSERT INTO products VALUES (1, 'X-1', 'Thing', 'A thing.', 100, 1);"
    )
    conn.commit()
    conn.close()
    db = Database(path, reset_on_start=False)  # keeps the data, adds the column
    with db.connect() as c:
        columns = {row["name"] for row in c.execute("PRAGMA table_info(users)")}
        assert "disabled" in columns
        assert c.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 1  # data kept


def test_the_handshake_advertises_account_control(tmp_path):
    from shop import integration

    assert "account_control" in integration.CAPABILITIES
    create_app(db_path=str(tmp_path / "s.db"), lab_token="t", integration_key="k" * 32)  # still builds
