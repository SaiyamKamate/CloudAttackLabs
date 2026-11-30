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
