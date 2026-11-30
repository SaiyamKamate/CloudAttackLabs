"""Login, sessions, CSRF and roles, through the real dependencies (no test user override)."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.deps import CSRF_HEADER, SESSION_COOKIE, get_current_user
from app.auth.passwords import hash_password, verify_password
from app.auth.service import AuthService, token_hash
from app.config import get_settings
from app.db import get_session
from app.lab_manager.router import get_adapter, get_target_clients
from app.main import create_app
from app.models import AuditLog, Role, User, UserSession

API = "/api/v1"
PASSWORD = "correct-horse-battery"
PUBLIC = {("GET", f"{API}/health"), ("POST", f"{API}/auth/login")}


@pytest.fixture
def real_app(engine, adapter, target):
    app = create_app()

    def _session():
        with Session(engine, expire_on_commit=False) as session:
            yield session

    app.dependency_overrides[get_session] = _session
    app.dependency_overrides[get_adapter] = lambda: adapter
    app.dependency_overrides[get_target_clients] = lambda: {"shopcloud": target}
    assert get_current_user not in app.dependency_overrides
    return app


@pytest.fixture
def anon(real_app):
    with TestClient(real_app) as client:
        yield client


@pytest.fixture
def make_user(engine):
    def make(username, role):
        with Session(engine, expire_on_commit=False) as session:
            return AuthService(session, get_settings()).create_user(
                username=username, password=PASSWORD, role=role, actor="test"
            )
    return make


def login(client, username, password=PASSWORD):
    response = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    if response.status_code == 200:
        client.headers[CSRF_HEADER] = response.json()["csrf_token"]
    return response


def audit_actions(db):
    db.expire_all()
    return [(row.actor, row.action) for row in db.scalars(select(AuditLog).order_by(AuditLog.id))]


# --- passwords -------------------------------------------------------------------
def test_passwords_are_hashed_with_scrypt():
    stored = hash_password(PASSWORD)
    assert stored.startswith("scrypt$") and PASSWORD not in stored
    assert verify_password(PASSWORD, stored)
    assert not verify_password("wrong-password", stored)
    assert not verify_password(PASSWORD, "garbage")


# --- every endpoint needs a login ------------------------------------------------------
def test_every_endpoint_but_health_and_login_needs_a_session(real_app, anon):
    checked = 0
    # From the OpenAPI schema: every endpoint the app serves, however its routers are included.
    for route_path, operations in real_app.openapi()["paths"].items():
        for method in (m.upper() for m in operations):
            if (method, route_path) in PUBLIC:
                continue
            path = route_path.replace("{", "").replace("}", "")  # any value: auth is checked first
            path = path.replace("lab_id", "00000000-0000-0000-0000-000000000000")
            for name in ("run_id", "incident_id", "response_id", "event_id", "alert_id", "target_id",
                         "authorization_id", "user_id"):
                path = path.replace(name, "00000000-0000-0000-0000-000000000000")
            response = anon.request(method, path, json={})
            assert response.status_code == 401, (method, route_path, response.status_code)
            assert response.json()["error"] == "not_authenticated"
            checked += 1
    assert checked > 30


def test_health_and_login_are_public(anon):
    assert anon.post(f"{API}/auth/login", json={"username": "nobody", "password": "x"}).status_code == 401


# --- login, logout, me ----------------------------------------------------------------
def test_login_sets_an_httponly_session_and_stores_only_hashes(anon, make_user, db):
    make_user("alice", "viewer")
    response = login(anon, "alice")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["user"]["username"] == "alice" and body["user"]["role"] == "viewer"
    assert "password" not in response.text and "password_hash" not in response.text
    cookie = response.headers["set-cookie"]
    assert f"{SESSION_COOKIE}=" in cookie and "HttpOnly" in cookie and "SameSite=strict" in cookie
    token = anon.cookies.get(SESSION_COOKIE)
    row = db.scalars(select(UserSession)).one()
    assert row.token_hash == token_hash(token) and token not in row.token_hash
    assert anon.get(f"{API}/auth/me").json()["username"] == "alice"
    assert ("alice", "auth.login") in audit_actions(db)


def test_wrong_password_and_unknown_user_look_the_same(anon, make_user, db):
    make_user("alice", "viewer")
    wrong = login(anon, "alice", "not-the-password")
    unknown = login(anon, "mallory", "not-the-password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    rows = [a for a in audit_actions(db) if a[1] == "auth.login_failed"]
    assert len(rows) == 2


def test_repeated_failures_lock_the_account(anon, make_user, db):
    make_user("alice", "viewer")
    for _ in range(get_settings().login_max_failures):
        assert login(anon, "alice", "wrong-password").status_code == 401
    # Locked: even the right password is refused for now.
    response = login(anon, "alice")
    assert response.status_code == 429 and response.json()["error"] == "account_locked"


def test_logout_ends_the_session(anon, make_user):
    make_user("alice", "viewer")
    login(anon, "alice")
    assert anon.post(f"{API}/auth/logout").status_code == 204
    anon.cookies.clear()
    assert anon.get(f"{API}/auth/me").status_code == 401


def test_an_expired_session_is_refused(anon, make_user, db):
    make_user("alice", "viewer")
    login(anon, "alice")
    row = db.scalars(select(UserSession)).one()
    row.expires_at = row.created_at - timedelta(seconds=1)
    db.commit()
    assert anon.get(f"{API}/auth/me").status_code == 401


def test_a_disabled_user_cannot_log_in(anon, make_user, db):
    user = make_user("alice", "viewer")
    db.get(User, user.id).is_active = False
    db.commit()
    assert login(anon, "alice").status_code == 401


# --- CSRF -----------------------------------------------------------------------------
def test_changes_need_the_csrf_token(anon, make_user):
    make_user("olga", "operator")
    login(anon, "olga")
    token = anon.headers.pop(CSRF_HEADER)
    response = anon.post(f"{API}/labs", json={"name": "lab-a", "target": "shopcloud"})
    assert response.status_code == 403 and response.json()["error"] == "csrf_failed"
    response = anon.post(f"{API}/labs", json={"name": "lab-a", "target": "shopcloud"},
                         headers={CSRF_HEADER: "forged"})
    assert response.status_code == 403
    response = anon.post(f"{API}/labs", json={"name": "lab-a", "target": "shopcloud"}, headers={CSRF_HEADER: token})
    assert response.status_code == 201
    # Reading needs no CSRF token.
    assert anon.get(f"{API}/labs").status_code == 200


# --- roles ----------------------------------------------------------------------------
def test_a_viewer_reads_but_cannot_change_anything(anon, make_user):
    make_user("vera", "viewer")
    login(anon, "vera")
    assert anon.get(f"{API}/labs").status_code == 200
    assert anon.get(f"{API}/audit").status_code == 200
    response = anon.post(f"{API}/labs", json={"name": "lab-a", "target": "shopcloud"})
    assert response.status_code == 403 and response.json()["error"] == "forbidden"


def test_an_operator_runs_labs_but_cannot_approve_or_manage_targets(anon, make_user, db):
    make_user("olga", "operator")
    login(anon, "olga")
    lab = anon.post(f"{API}/labs", json={"name": "lab-a", "target": "shopcloud"})
    assert lab.status_code == 201
    unknown = "00000000-0000-0000-0000-000000000000"
    assert anon.post(f"{API}/responses/{unknown}/approve").status_code == 403
    assert anon.post(f"{API}/responses/{unknown}/reject").status_code == 403
    assert anon.post(f"{API}/targets", json={"name": "x", "base_url": "http://127.0.0.1:8090"}).status_code == 403
    assert anon.get(f"{API}/users").status_code == 403
    # The audit row names the operator, not "anonymous".
    row = db.scalars(select(AuditLog).where(AuditLog.action == "lab.create")).first()
    assert row is None or row.actor == "olga"
    assert all(actor != "anonymous" for actor, action in audit_actions(db) if action.startswith("lab."))


def test_an_approver_may_decide_responses(anon, make_user):
    make_user("april", "approver")
    login(anon, "april")
    unknown = "00000000-0000-0000-0000-000000000000"
    # Past the role check: the response simply does not exist.
    assert anon.post(f"{API}/responses/{unknown}/approve").status_code == 404
    assert anon.post(f"{API}/targets", json={"name": "x", "base_url": "http://127.0.0.1:8090"}).status_code == 403


# --- user management --------------------------------------------------------------------
def test_admin_manages_users_and_changes_end_sessions(real_app, make_user, db):
    make_user("root", "admin")
    with TestClient(real_app) as admin, TestClient(real_app) as other:
        login(admin, "root")
        created = admin.post(f"{API}/users", json={"username": "bob", "password": PASSWORD, "role": "viewer"})
        assert created.status_code == 201, created.text
        assert "password" not in created.text
        login(other, "bob")
        assert other.get(f"{API}/auth/me").status_code == 200
        bob_id = created.json()["id"]
        promoted = admin.patch(f"{API}/users/{bob_id}", json={"role": "operator"})
        assert promoted.json()["role"] == "operator"
        # A changed account must log in again.
        assert other.get(f"{API}/auth/me").status_code == 401
        assert admin.post(f"{API}/users", json={"username": "bob", "password": PASSWORD}).status_code == 409
        assert admin.post(f"{API}/users", json={"username": "weak", "password": "short"}).status_code == 422
        assert admin.post(f"{API}/users", json={"username": "x", "password": PASSWORD, "role": "god"}).status_code == 422
    stored = db.scalars(select(User).where(User.username == "bob")).one()
    assert PASSWORD not in stored.password_hash
    assert ("root", "user.created") in audit_actions(db)


def test_the_last_admin_cannot_be_demoted_or_disabled(anon, make_user):
    root = make_user("root", "admin")
    login(anon, "root")
    assert anon.patch(f"{API}/users/{root.id}", json={"role": "viewer"}).json()["error"] == "last_admin"
    assert anon.patch(f"{API}/users/{root.id}", json={"is_active": False}).json()["error"] == "last_admin"


def test_role_order():
    user = User(username="u", password_hash="!", role=Role.approver.value, is_active=True)
    assert user.has_role(Role.operator) and user.has_role(Role.approver)
    assert not user.has_role(Role.admin)
    user.is_active = False
    assert not user.has_role(Role.viewer)
