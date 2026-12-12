"""Alembic migrations against a real PostgreSQL: upgrade, data move, model parity, downgrade.

Opt-in: set TEST_DATABASE_URL to a *disposable* database whose name contains
"test" (scripts/test.sh starts one in a throwaway container). Every table in it
is dropped. It is never the platform's own database.

    TEST_DATABASE_URL=postgresql+psycopg://cal:cal@127.0.0.1:55432/cal_test pytest -m postgres
"""
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

URL = os.environ.get("TEST_DATABASE_URL", "")
BACKEND = Path(__file__).resolve().parents[1]

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL is not set"),
]

KEY = "integration-key-for-tests-0123456789abcdef"
TOKEN = "control-token-for-tests"


@pytest.fixture
def pg(monkeypatch):
    database = make_url(URL).database or ""
    if "test" not in database:
        pytest.fail(f"refusing to use database '{database}': its name must contain 'test'")
    monkeypatch.setenv("DATABASE_URL", URL)
    from app.config import get_settings

    get_settings.cache_clear()
    engine = create_engine(URL)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    yield engine
    engine.dispose()
    get_settings.cache_clear()


def alembic(command, *args):
    from alembic import command as commands
    from alembic.config import Config

    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "alembic"))
    getattr(commands, command)(config, *args)


def test_upgrade_moves_secrets_matches_models_and_downgrades(pg):
    alembic("upgrade", "0003")
    lab_id, target_id = uuid.uuid4(), uuid.uuid4()
    now = datetime.now(timezone.utc)
    with pg.begin() as conn:
        conn.execute(text(
            "INSERT INTO labs (id, name, target, environment, status, created_at, updated_at) "
            "VALUES (:id, 'shop (external)', 'shop', 'external', 'running', :now, :now)"), {"id": lab_id, "now": now})
        conn.execute(text(
            "INSERT INTO targets (id, name, kind, base_url, resolved_ip, port, integration_key, control_token, "
            "status, lab_id, created_at, updated_at, telemetry_verified_at) VALUES (:id, 'shop', 'shopcloud', "
            "'http://127.0.0.1:8090', '127.0.0.1', 8090, :key, :token, 'verified', :lab, :now, :now, :now)"),
            {"id": target_id, "key": KEY, "token": TOKEN, "lab": lab_id, "now": now})
        conn.execute(text(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (:id, 'old', 'x', :now)"),
            {"id": uuid.uuid4(), "now": now})

    alembic("upgrade", "head")

    columns = {c["name"] for c in inspect(pg).get_columns("targets")}
    assert "integration_key" not in columns and "control_token" not in columns
    with pg.connect() as conn:
        rows = conn.execute(text("SELECT name, ciphertext FROM target_secrets ORDER BY name")).all()
        assert [r.name for r in rows] == ["control_token", "integration_key"]
        assert all(KEY not in r.ciphertext and TOKEN not in r.ciphertext for r in rows)
        source = conn.execute(text("SELECT kind, status FROM telemetry_sources")).one()
        assert tuple(source) == ("shopcloud_feed", "verified")
        user = conn.execute(text("SELECT role, is_active, failed_logins FROM users")).one()
        assert tuple(user) == ("viewer", True, 0)  # existing users get the least role

    # The ORM reads the moved secrets back.
    from sqlalchemy.orm import Session
    from app.models import Target

    with Session(pg) as session:
        target = session.get(Target, target_id)
        assert target.integration_key == KEY and target.control_token == TOKEN

    # The migrated schema is exactly what the models describe.
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from app.models import Base

    with pg.connect() as conn:
        context = MigrationContext.configure(conn, opts={"compare_type": True})
        diff = compare_metadata(context, Base.metadata)
    assert diff == [], diff

    alembic("downgrade", "0003")
    with pg.connect() as conn:
        row = conn.execute(text("SELECT integration_key, control_token FROM targets")).one()
        assert tuple(row) == (KEY, TOKEN)
        assert "target_secrets" not in inspect(pg).get_table_names()

    alembic("upgrade", "head")
    alembic("downgrade", "base")
    assert set(inspect(pg).get_table_names()) <= {"alembic_version"}


LEGACY_EXPLANATION = (
    "Risk score: 40 out of 100.\n"
    "+40: the highest alert severity is medium.\n"
    "+20: 10 event(s) over the detection threshold of 10 (2 points each, at most 20).\n"
    "+0: 0 additional correlated alert(s) (5 points each, at most 15).\n"
    "-20: a response action (temporary_rate_limit) was verified as working.\n"
    "This score is a simple rule of thumb for comparing incidents inside this lab."
)


def test_0005_keeps_existing_scores_and_starts_their_history(pg):
    alembic("upgrade", "0004")
    lab_id, scored, unscored = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    created = datetime(2026, 11, 20, 9, 30, tzinfo=timezone.utc)
    with pg.begin() as conn:
        conn.execute(text(
            "INSERT INTO labs (id, name, target, environment, status, created_at, updated_at) "
            "VALUES (:id, 'evaluation', 'shopcloud', 'docker', 'stopped', :now, :now)"), {"id": lab_id, "now": created})
        for incident_id, score, explanation in ((scored, 40, LEGACY_EXPLANATION), (unscored, None, None)):
            conn.execute(text(
                "INSERT INTO incidents (id, lab_id, title, status, risk_score, risk_explanation, created_at) "
                "VALUES (:id, :lab, 'Repeated Failed Login Attempts', 'open', :score, :explanation, :created)"),
                {"id": incident_id, "lab": lab_id, "score": score, "explanation": explanation, "created": created})

    alembic("upgrade", "head")

    with pg.connect() as conn:
        rows = {r.id: r for r in conn.execute(text("SELECT id, risk_score, risk_explanation, risk_level FROM incidents"))}
        assert (rows[scored].risk_score, rows[scored].risk_explanation, rows[scored].risk_level) == (
            40, LEGACY_EXPLANATION, "medium")
        assert (rows[unscored].risk_score, rows[unscored].risk_level) == (None, None)
        history = conn.execute(text(
            "SELECT incident_id, trigger, actor, score, level, previous_score, model_version, factors, explanation, "
            "assessed_at FROM incident_risk_assessments")).all()
    assert len(history) == 1  # only the scored incident
    row = history[0]
    assert (row.incident_id, row.trigger, row.actor, row.score, row.level, row.previous_score, row.model_version) == (
        scored, "migrated", "migration", 40, "medium", None, "legacy")
    assert [f["points"] for f in row.factors] == [40, 20, 0, -20]
    assert row.factors[3]["reason"] == "a response action (temporary_rate_limit) was verified as working"
    assert row.explanation == LEGACY_EXPLANATION and row.assessed_at == created

    alembic("downgrade", "0004")
    assert "incident_risk_assessments" not in inspect(pg).get_table_names()
    assert "risk_level" not in {c["name"] for c in inspect(pg).get_columns("incidents")}
    with pg.connect() as conn:
        assert conn.execute(text("SELECT risk_score, risk_explanation FROM incidents WHERE id = :id"),
                            {"id": scored}).one() == (40, LEGACY_EXPLANATION)


def test_0006_turns_existing_responses_into_one_action_plans(pg):
    alembic("upgrade", "0005")
    lab_id, incident_id = uuid.uuid4(), uuid.uuid4()
    verified, rejected, failed = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    at = datetime(2026, 11, 20, 9, 30, tzinfo=timezone.utc)
    with pg.begin() as conn:
        conn.execute(text(
            "INSERT INTO labs (id, name, target, environment, status, created_at, updated_at) "
            "VALUES (:id, 'evaluation', 'shopcloud', 'docker', 'running', :at, :at)"), {"id": lab_id, "at": at})
        conn.execute(text(
            "INSERT INTO incidents (id, lab_id, title, status, created_at) VALUES (:id, :lab, 'x', 'open', :at)"),
            {"id": incident_id, "lab": lab_id, "at": at})
        rows = [
            (verified, "temporary_rate_limit", '{"max_attempts": 5, "window_seconds": 60}', "verified", "olivia",
             '{"check": "login_returns_429", "passed": true}'),
            (rejected, "stop_container", '{"target": "test_container", "container_id": "abc123"}', "rejected", "bob",
             None),
            (failed, "temporary_rate_limit", '{"max_attempts": 5, "window_seconds": 60}', "failed", "bob",
             '{"stage": "execute", "passed": false, "error": "HTTP 403"}'),
        ]
        for i, (rid, action, params, status, decider, result) in enumerate(rows):
            conn.execute(text(
                "INSERT INTO response_actions (id, incident_id, action, parameters, status, requested_at, decided_at, "
                "decided_by, executed_at, verified_at, verification_result) VALUES (:id, :inc, :action, "
                "CAST(:params AS JSON), :status, :at, :at, :decider, :at, :at, CAST(:result AS JSON))"),
                {"id": rid, "inc": incident_id, "action": action, "params": params, "status": status, "at": at,
                 "decider": decider, "result": result})
        conn.execute(text(
            "INSERT INTO audit_log (timestamp, actor, action, object_type, object_id, detail) "
            "VALUES (:at, 'otto', 'response.requested', 'response_action', :id, NULL)"), {"at": at, "id": str(verified)})

    alembic("upgrade", "head")

    with pg.connect() as conn:
        actions = {r.id: r for r in conn.execute(text(
            "SELECT id, status, plan_id, sequence, adapter, resource_key, requested_by FROM response_actions"))}
        plans = {r.id: r for r in conn.execute(text("SELECT id, status, created_by, policy_version FROM response_plans"))}
        approvals = conn.execute(text("SELECT action_id, decision, decided_by, role FROM response_approvals")).all()
        attempts = conn.execute(text("SELECT action_id, kind, outcome FROM response_attempts")).all()
        locks = conn.execute(text("SELECT resource_key, action_id FROM response_resource_locks")).all()
    # Statuses unchanged; one plan each, with a status derived from its action.
    assert {rid: actions[rid].status for rid in actions} == {verified: "verified", rejected: "rejected", failed: "failed"}
    assert {actions[rid].status: plans[actions[rid].plan_id].status for rid in actions} == {
        "verified": "completed", "rejected": "rejected", "failed": "failed"}
    assert all(p.policy_version == "legacy" for p in plans.values()) and len(plans) == 3
    assert actions[verified].requested_by == "otto" and actions[rejected].requested_by == "anonymous"
    assert (actions[verified].adapter, actions[rejected].adapter) == ("shopcloud_rate_limit", "docker_test_container")
    assert actions[rejected].resource_key == "docker:abc123"
    assert sorted((a.decision, a.decided_by, a.role) for a in approvals) == [
        ("approved", "bob", "unknown"), ("approved", "olivia", "unknown"), ("rejected", "bob", "unknown")]
    assert sorted((a.action_id == failed, a.kind, a.outcome) for a in attempts) == [
        (False, "verify", "passed"), (True, "execute", "failed")]
    assert locks == [(f"shopcloud:{lab_id}:rate_limit", verified)]  # only the change still in effect

    # The ORM reads the backfilled rows.
    from sqlalchemy.orm import Session
    from app.models import ResponseAction

    with Session(pg) as session:
        row = session.get(ResponseAction, verified)
        assert row.plan.status == "completed" and [a.decision for a in row.approvals] == ["approved"]

    alembic("downgrade", "0005")
    names = set(inspect(pg).get_table_names())
    assert not names & {"response_plans", "response_approvals", "response_attempts", "response_resource_locks",
                        "response_recommendations"}
    assert "plan_id" not in {c["name"] for c in inspect(pg).get_columns("response_actions")}
    with pg.connect() as conn:
        kept = dict(conn.execute(text("SELECT id, status FROM response_actions")).all())
    assert kept == {verified: "verified", rejected: "rejected", failed: "failed"}
    alembic("upgrade", "head")  # and up again


def test_0007_adds_cloud_authorizations_with_one_active_row_per_lab(pg):
    from sqlalchemy.exc import IntegrityError

    alembic("upgrade", "0006")
    lab_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    with pg.begin() as conn:
        conn.execute(text(
            "INSERT INTO labs (id, name, target, environment, status, created_at, updated_at) "
            "VALUES (:id, 'aws-iam-lab', 'aws_iam', 'aws', 'created', :now, :now)"), {"id": lab_id, "now": now})

    alembic("upgrade", "0007")
    insert = text(
        "INSERT INTO cloud_experiment_authorizations (id, lab_id, status, account_id, region, role_path, role_name, "
        "scenario_ids, max_runs, runs_used, max_attempts, scope_fingerprint, acknowledgement, granted_by, "
        "created_at, expires_at) VALUES (:id, :lab, :status, '123456789012', 'us-east-1', '/cal-d4/', "
        "'cal-d4-lab', '[\"iam_policy_modification\"]', 1, 0, 1, :fp, 'ack', 'admin', :now, :now)")
    row = {"lab": lab_id, "fp": "0" * 64, "now": now}
    with pg.begin() as conn:
        conn.execute(insert, {**row, "id": uuid.uuid4(), "status": "active"})
        conn.execute(insert, {**row, "id": uuid.uuid4(), "status": "revoked"})
        conn.execute(insert, {**row, "id": uuid.uuid4(), "status": "expired"})
    with pytest.raises(IntegrityError):
        with pg.begin() as conn:
            conn.execute(insert, {**row, "id": uuid.uuid4(), "status": "active"})
    indexes = {i["name"]: i for i in inspect(pg).get_indexes("cloud_experiment_authorizations")}
    assert indexes["uq_cloud_authorizations_one_active"]["unique"]

    alembic("downgrade", "0006")
    assert "cloud_experiment_authorizations" not in inspect(pg).get_table_names()
    with pg.connect() as conn:
        assert conn.execute(text("SELECT name FROM labs")).scalar_one() == "aws-iam-lab"  # untouched
    alembic("upgrade", "head")  # and up again
