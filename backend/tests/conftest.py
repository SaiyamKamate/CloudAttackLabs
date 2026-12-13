"""Shared fixtures. Unit tests use an in-memory SQLite database and fakes, so they need no Docker."""
import os
import sys
from pathlib import Path

# The tests run with the default telemetry source whatever the shell says; the
# Loki tests choose Loki explicitly.
os.environ["TELEMETRY_SOURCE"] = "docker"
# Stored secrets are encrypted with this throwaway key (never a key file in the repository).
from cryptography.fernet import Fernet  # noqa: E402

os.environ["CAL_SECRET_KEY"] = Fernet.generate_key().decode()

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from app.auth.deps import get_current_user  # noqa: E402
from app.db import get_session  # noqa: E402
from app.lab_manager.adapter import ContainerStatus, LabAdapter, LabAdapterError  # noqa: E402
from app.lab_manager.router import get_adapter, get_target_clients  # noqa: E402
from app.lab_manager.target import (  # noqa: E402
    METHOD_CHECK_METHODS,
    AccessResult,
    LoginResult,
    MethodCheckResult,
    TargetError,
    TargetHealth,
)
from app.main import create_app  # noqa: E402
from app.models import Base, User  # noqa: E402

# The user every API test acts as, unless it is about login and roles
# (test_auth.py exercises the real session, CSRF and role checks).
TEST_USERNAME = "test-admin"


def as_user(app, role: str = "admin", username: str = TEST_USERNAME) -> User:
    """Make every request to `app` come from this user, without a login."""
    user = User(username=username, password_hash="!", role=role, is_active=True)
    app.dependency_overrides[get_current_user] = lambda: user
    return user


class FakeAdapter(LabAdapter):
    """Pretends to be the lab runtime and records what it was asked to do."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.running = False
        self.fail_on: set[str] = set()
        self.generation = 0  # goes up each time the container is (re)created

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if name in self.fail_on:
            raise LabAdapterError(f"fake {name} failure")

    def start(self) -> None:
        self._call("start")
        if self.generation == 0:
            self.generation = 1
        self.running = True
        self.down = {}

    def stop(self) -> None:
        self._call("stop")
        self.running = False

    def reset(self) -> None:
        self._call("reset")
        self.generation += 1
        self.running = True
        self.down = {}

    # The lab's services, as in lab/docker-compose.lab.yml (Falco is optional).
    services = ("shopcloud", "test_container")

    def status(self) -> list[ContainerStatus]:
        self._call("status")
        if self.generation == 0:
            return []
        rows = [
            ContainerStatus(
                service="shopcloud",
                name="cloudattacklab-lab-shopcloud-1",
                container_id=f"fake{self.generation}",
                state="running" if self.running else "exited",
                health="healthy" if self.running else None,
            )
        ]
        if "test_container" in self.services:
            rows.append(
                ContainerStatus(
                    service="test_container",
                    name="cloudattacklab-lab-test_container-1",
                    container_id=f"faketc{self.generation}",
                    state="running" if self.running else "exited",
                    health=None,
                )
            )
        # Containers a test took down by hand: service -> state.
        down = getattr(self, "down", {})
        return [
            ContainerStatus(r.service, r.name, r.container_id, down[r.service], None) if r.service in down else r
            for r in rows
        ]

    def logs(self, service, since=None) -> str:
        # Canned log text for telemetry collection; empty by default.
        return getattr(self, "log_text", "")


class FakeTarget:
    """Pretends to be ShopCloud, answering only while the fake container runs."""

    def __init__(self, adapter: FakeAdapter) -> None:
        self.adapter = adapter
        self.reset_calls = 0
        self.fail_reset = False
        # test_account pre-flight: which accounts may log in, and a switch to fail them.
        self.valid_accounts = {"lab_user": "lab-user-pass", "lab_restricted": "lab-restricted-pass"}
        self.fail_login = False
        self.logins: list[tuple[str, str]] = []
        self.rate_limit_calls: list[dict] = []
        # The rate limit, as ShopCloud keeps it. `applies_limit = False` is a broken
        # target that accepts the setting but never answers 429.
        self.rate_limit = {"enabled": False, "max_attempts": 5, "window_seconds": 60}
        self.applies_limit = True
        self.fail_rate_limit = False
        self._attempts = 0
        # The protected resource: only role `user` may read orders. `restriction_broken`
        # is a broken target that lets the restricted account in.
        self.roles = {"lab_user": "user", "lab_restricted": "restricted"}
        self.restriction_broken = False
        self.fail_orders = False
        self.order_reads: list[str] = []
        # The read-only product list: the status each refused method gets.
        self.method_status = 405
        self.method_checks = 0
        # Suspended test accounts, as ShopCloud keeps them (/lab/accounts). `ignores_suspension`
        # is a broken target that accepts the change but still lets the account in.
        self.disabled_accounts: set[str] = set()
        self.account_calls: list[tuple[str, bool]] = []
        self.ignores_suspension = False
        self.fail_accounts = False

    def health(self) -> TargetHealth:
        if not self.adapter.running:
            return TargetHealth(reachable=False, healthy=False, error="ConnectError: connection refused")
        return TargetHealth(reachable=True, healthy=True, status_code=200, body={"status": "ok"})

    def wait_healthy(self, timeout_seconds: float = 30) -> TargetHealth:
        result = self.health()
        if not result.healthy:
            raise TargetError("fake target is not healthy")
        return result

    def reset(self) -> None:
        self.reset_calls += 1
        if self.fail_reset:
            raise TargetError("POST /lab/reset returned HTTP 403")
        self.rate_limit = {"enabled": False, "max_attempts": 5, "window_seconds": 60}  # baseline
        self._attempts = 0
        self.disabled_accounts = set()

    def login(self, username: str, password: str) -> LoginResult:
        self.logins.append((username, password))
        if self.rate_limit["enabled"] and self.applies_limit:
            if self._attempts >= self.rate_limit["max_attempts"]:
                return LoginResult(ok=False, status_code=429)
            self._attempts += 1
        if username in self.disabled_accounts and not self.ignores_suspension:
            return LoginResult(ok=False, status_code=403)
        if self.fail_login:
            return LoginResult(ok=False, status_code=401)
        ok = self.valid_accounts.get(username) == password
        return LoginResult(ok=ok, status_code=200 if ok else 401)

    def read_orders(self, username: str, password: str) -> AccessResult:
        self.order_reads.append(username)
        if self.fail_orders:
            return AccessResult(error="ConnectError: connection refused")
        if self.valid_accounts.get(username) != password:
            return AccessResult(login_status=401, error="login did not return 200")
        allowed = self.roles.get(username) == "user" or self.restriction_broken
        return AccessResult(login_status=200, status_code=200 if allowed else 403)

    def check_refused_methods(self) -> MethodCheckResult:
        self.method_checks += 1
        return MethodCheckResult(
            statuses={method: self.method_status for method in METHOD_CHECK_METHODS},
            products_unchanged=self.method_status == 405,
        )

    def get_rate_limit(self) -> dict:
        if self.fail_rate_limit:
            raise TargetError("GET /lab/rate-limit returned HTTP 403")
        return dict(self.rate_limit)

    def set_rate_limit(self, enabled: bool, max_attempts=None, window_seconds=None):
        self.rate_limit_calls.append(
            {"enabled": enabled, "max_attempts": max_attempts, "window_seconds": window_seconds}
        )
        if self.fail_rate_limit:
            raise TargetError("POST /lab/rate-limit returned HTTP 403")
        self.rate_limit = {
            "enabled": enabled,
            "max_attempts": max_attempts if max_attempts is not None else self.rate_limit["max_attempts"],
            "window_seconds": window_seconds if window_seconds is not None else self.rate_limit["window_seconds"],
        }
        self._attempts = 0
        return dict(self.rate_limit)

    def get_account(self, username: str) -> dict:
        if self.fail_accounts:
            raise TargetError(f"GET /lab/accounts/{username} returned HTTP 403")
        return {"username": username, "disabled": username in self.disabled_accounts, "active_sessions": 0}

    def set_account_disabled(self, username: str, disabled: bool) -> dict:
        self.account_calls.append((username, disabled))
        if self.fail_accounts:
            raise TargetError(f"POST /lab/accounts/{username} returned HTTP 403")
        if disabled:
            self.disabled_accounts.add(username)
        else:
            self.disabled_accounts.discard(username)
        return {**self.get_account(username), "sessions_revoked": 0}


@pytest.fixture
def engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def db(engine):
    """A session for looking at what the API wrote."""
    with Session(engine) as session:
        yield session


@pytest.fixture
def app(engine):
    app = create_app()

    def _session():
        with Session(engine, expire_on_commit=False) as session:
            yield session

    app.dependency_overrides[get_session] = _session
    as_user(app)
    return app


@pytest.fixture
def adapter():
    return FakeAdapter()


@pytest.fixture
def target(adapter):
    return FakeTarget(adapter)


@pytest.fixture
def client(app, adapter, target):
    app.dependency_overrides[get_adapter] = lambda: adapter
    app.dependency_overrides[get_target_clients] = lambda: {"shopcloud": target}
    with TestClient(app) as client:
        yield client
