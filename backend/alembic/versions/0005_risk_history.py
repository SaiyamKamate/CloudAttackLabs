"""Phase 2: risk engine history

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-30 16:00:00.000000

- incidents.risk_level: the level of the latest assessment (low, medium, high,
  critical with the default model).
- incident_risk_assessments: one row per assessment, with its trigger, actor,
  score, level, previous score, model version, every factor and the explanation.

Every incident that already has a score keeps it unchanged, and gets one history
row with trigger "migrated" and model version "legacy": its factors are read
from the stored explanation ("+60: the highest alert severity is high."), and its
level uses the default model's ranges (0, 25, 50, 75). Nothing is recomputed.
The downgrade drops the table and the column; risk_score and risk_explanation
are untouched either way.
"""
import re
import uuid
from datetime import datetime, timezone
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: Union[str, None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

LEGACY_LEVELS = ((75, "critical"), (50, "high"), (25, "medium"), (0, "low"))
FACTOR_LINE = re.compile(r"^([+-]\d+): (.*?)\.?$")


def legacy_level(score: int) -> str:
    return next(name for minimum, name in LEGACY_LEVELS if score >= minimum)


def legacy_factors(explanation: str) -> list[dict]:
    factors = []
    for line in (explanation or "").splitlines():
        match = FACTOR_LINE.match(line.strip())
        if match:
            factors.append({"key": "legacy", "points": int(match.group(1)), "value": None, "reason": match.group(2)})
    return factors


def upgrade() -> None:
    op.add_column("incidents", sa.Column("risk_level", sa.String(length=20), nullable=True))
    assessments = op.create_table(
        "incident_risk_assessments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("trigger", sa.String(length=30), nullable=False),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("level", sa.String(length=20), nullable=False),
        sa.Column("previous_score", sa.Integer(), nullable=True),
        sa.Column("model_version", sa.String(length=40), nullable=False),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_risk_assessments_incident_id", "incident_risk_assessments", ["incident_id"])
    op.create_index("ix_incident_risk_assessments_assessed_at", "incident_risk_assessments", ["assessed_at"])

    # Existing scores: keep them, record them as the first history row.
    bind = op.get_bind()
    incidents = sa.table(
        "incidents",
        sa.column("id", sa.Uuid()),
        sa.column("risk_score", sa.Integer()),
        sa.column("risk_explanation", sa.Text()),
        sa.column("risk_level", sa.String()),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    rows = bind.execute(
        sa.select(incidents.c.id, incidents.c.risk_score, incidents.c.risk_explanation, incidents.c.created_at)
        .where(incidents.c.risk_score.is_not(None))
    ).all()
    now = datetime.now(timezone.utc)
    history = []
    for row in rows:
        level = legacy_level(row.risk_score)
        bind.execute(incidents.update().where(incidents.c.id == row.id).values(risk_level=level))
        history.append({
            "id": uuid.uuid4(),
            "incident_id": row.id,
            "assessed_at": row.created_at or now,
            "trigger": "migrated",
            "actor": "migration",
            "score": row.risk_score,
            "level": level,
            "previous_score": None,
            "model_version": "legacy",
            "factors": legacy_factors(row.risk_explanation),
            "explanation": row.risk_explanation or f"Risk score: {row.risk_score} out of 100.",
        })
    if history:
        op.bulk_insert(assessments, history)


def downgrade() -> None:
    op.drop_index("ix_incident_risk_assessments_assessed_at", table_name="incident_risk_assessments")
    op.drop_index("ix_incident_risk_assessments_incident_id", table_name="incident_risk_assessments")
    op.drop_table("incident_risk_assessments")
    op.drop_column("incidents", "risk_level")
