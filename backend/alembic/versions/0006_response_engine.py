"""Phase 3: response engine (plans, recommendations, approvals, attempts, resource locks)

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-01 10:00:00.000000

- response_plans, response_recommendations, response_approvals, response_attempts,
  response_resource_locks: new tables.
- response_actions: plan, order, dependencies, adapter, target, resource key,
  requester, preview, captured state, expiry and rollback columns.

Every existing response keeps its status and timestamps unchanged. Each one gets:
- a one-action plan, with a status derived from the action;
- `requested_by` from its `response.requested` audit row ("anonymous" before logins existed);
- its decision (decided_by) as one response_approvals row, role "unknown";
- its stored verification_result as one "verify" attempt;
- a resource lock if its change is still in effect (executed or verified).
The downgrade drops the new tables and columns; the response rows stay as they were.
"""
import uuid
from datetime import datetime, timezone
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: Union[str, None] = "0005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ADAPTERS = {"temporary_rate_limit": "shopcloud_rate_limit", "stop_container": "docker_test_container"}
APPLIED = ("executed", "verified")
PLAN_STATUS = {
    "pending_approval": "pending_approval",
    "approved": "in_progress",
    "executed": "in_progress",
    "verified": "completed",
    "reverted": "completed",
    "failed": "failed",
    "rejected": "rejected",
}

def new_columns() -> tuple[sa.Column, ...]:
    """Fresh Column objects each time (a Column can belong to one table only)."""
    return (
        sa.Column("plan_id", sa.Uuid(), nullable=True),
        sa.Column("sequence", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("depends_on", sa.JSON(), nullable=True),
        sa.Column("stop_on_failure", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("adapter", sa.String(length=40), nullable=True),
        sa.Column("target_ref", sa.JSON(), nullable=True),
        sa.Column("resource_key", sa.String(length=200), nullable=True),
        sa.Column("requested_by", sa.String(length=64), nullable=True),
        sa.Column("recommendation_id", sa.Uuid(), nullable=True),
        sa.Column("idempotency_key", sa.String(length=64), nullable=True),
        sa.Column("impact", sa.JSON(), nullable=True),
        sa.Column("impact_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("pre_state", sa.JSON(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rolled_back_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rollback_result", sa.JSON(), nullable=True),
    )


def resource_key(action: str, lab_id, parameters: dict) -> str | None:
    if action == "temporary_rate_limit" and lab_id is not None:
        return f"shopcloud:{lab_id}:rate_limit"
    if action == "stop_container" and parameters.get("container_id"):
        return f"docker:{parameters['container_id']}"
    return None


def upgrade() -> None:
    op.create_table(
        "response_plans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("policy_version", sa.String(length=40), nullable=True),
        sa.Column("risk_score_at_creation", sa.Integer(), nullable=True),
        sa.Column("risk_level_at_creation", sa.String(length=20), nullable=True),
        sa.Column("cancelled_by", sa.String(length=64), nullable=True),
        sa.Column("cancel_reason", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_response_plans_incident_id", "response_plans", ["incident_id"])
    op.create_table(
        "response_recommendations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("benefit", sa.Text(), nullable=False),
        sa.Column("side_effects", sa.Text(), nullable=False),
        sa.Column("reversible", sa.Boolean(), nullable=False),
        sa.Column("requires_approval", sa.Boolean(), nullable=False),
        sa.Column("blocked_reason", sa.Text(), nullable=True),
        sa.Column("policy_version", sa.String(length=40), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_response_recommendations_incident_id", "response_recommendations", ["incident_id"])

    for column in new_columns():
        op.add_column("response_actions", column)
    op.create_foreign_key("fk_response_actions_plan_id", "response_actions", "response_plans", ["plan_id"], ["id"])
    op.create_foreign_key(
        "fk_response_actions_recommendation_id", "response_actions", "response_recommendations",
        ["recommendation_id"], ["id"],
    )
    op.create_index("ix_response_actions_plan_id", "response_actions", ["plan_id"])

    op.create_table(
        "response_approvals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("action_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(length=20), nullable=False),
        sa.Column("decided_by", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("preview_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["action_id"], ["response_actions.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_response_approvals_action_id", "response_approvals", ["action_id"])
    op.create_table(
        "response_attempts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("action_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("outcome", sa.String(length=20), nullable=True),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["action_id"], ["response_actions.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_response_attempts_action_id", "response_attempts", ["action_id"])
    op.create_table(
        "response_resource_locks",
        sa.Column("resource_key", sa.String(length=200), nullable=False),
        sa.Column("action_id", sa.Uuid(), nullable=False),
        sa.Column("acquired_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["action_id"], ["response_actions.id"]),
        sa.PrimaryKeyConstraint("resource_key"),
    )

    _backfill()


def _backfill() -> None:
    bind = op.get_bind()
    now = datetime.now(timezone.utc)
    actions = sa.table(
        "response_actions",
        sa.column("id", sa.Uuid()), sa.column("incident_id", sa.Uuid()), sa.column("action", sa.String()),
        sa.column("parameters", sa.JSON()), sa.column("status", sa.String()),
        sa.column("requested_at", sa.DateTime(timezone=True)), sa.column("decided_at", sa.DateTime(timezone=True)),
        sa.column("decided_by", sa.String()), sa.column("executed_at", sa.DateTime(timezone=True)),
        sa.column("verified_at", sa.DateTime(timezone=True)), sa.column("verification_result", sa.JSON()),
        sa.column("plan_id", sa.Uuid()), sa.column("adapter", sa.String()), sa.column("resource_key", sa.String()),
        sa.column("requested_by", sa.String()), sa.column("target_ref", sa.JSON()),
    )
    incidents = sa.table("incidents", sa.column("id", sa.Uuid()), sa.column("lab_id", sa.Uuid()))
    audit = sa.table(
        "audit_log", sa.column("actor", sa.String()), sa.column("action", sa.String()),
        sa.column("object_type", sa.String()), sa.column("object_id", sa.String()),
    )
    plans = sa.table(
        "response_plans",
        sa.column("id", sa.Uuid()), sa.column("incident_id", sa.Uuid()), sa.column("status", sa.String()),
        sa.column("created_by", sa.String()), sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("updated_at", sa.DateTime(timezone=True)), sa.column("policy_version", sa.String()),
    )
    approvals = sa.table(
        "response_approvals",
        sa.column("id", sa.Uuid()), sa.column("action_id", sa.Uuid()), sa.column("decision", sa.String()),
        sa.column("decided_by", sa.String()), sa.column("role", sa.String()), sa.column("reason", sa.Text()),
        sa.column("decided_at", sa.DateTime(timezone=True)),
    )
    attempts = sa.table(
        "response_attempts",
        sa.column("id", sa.Uuid()), sa.column("action_id", sa.Uuid()), sa.column("kind", sa.String()),
        sa.column("actor", sa.String()), sa.column("started_at", sa.DateTime(timezone=True)),
        sa.column("finished_at", sa.DateTime(timezone=True)), sa.column("outcome", sa.String()),
        sa.column("result", sa.JSON()), sa.column("error", sa.Text()),
    )
    locks = sa.table(
        "response_resource_locks",
        sa.column("resource_key", sa.String()), sa.column("action_id", sa.Uuid()),
        sa.column("acquired_at", sa.DateTime(timezone=True)),
    )

    labs = {row.id: row.lab_id for row in bind.execute(sa.select(incidents.c.id, incidents.c.lab_id))}
    requesters = {
        row.object_id: row.actor
        for row in bind.execute(
            sa.select(audit.c.object_id, audit.c.actor)
            .where(audit.c.object_type == "response_action", audit.c.action == "response.requested")
        )
    }
    rows = bind.execute(sa.select(actions).order_by(actions.c.requested_at)).all()
    for row in rows:
        plan_id = uuid.uuid4()
        requester = requesters.get(str(row.id), "anonymous")
        requested_at = row.requested_at or now
        parameters = row.parameters or {}
        key = resource_key(row.action, labs.get(row.incident_id), parameters)
        bind.execute(plans.insert().values(
            id=plan_id, incident_id=row.incident_id, status=PLAN_STATUS.get(row.status, "failed"),
            created_by=requester, created_at=requested_at, updated_at=requested_at, policy_version="legacy",
        ))
        target_ref = {"container_id": parameters["container_id"]} if parameters.get("container_id") else (
            {"lab_id": str(labs[row.incident_id])} if labs.get(row.incident_id) else None)
        bind.execute(actions.update().where(actions.c.id == row.id).values(
            plan_id=plan_id, adapter=ADAPTERS.get(row.action), resource_key=key, requested_by=requester,
            target_ref=target_ref,
        ))
        if row.decided_by:
            bind.execute(approvals.insert().values(
                id=uuid.uuid4(), action_id=row.id,
                decision="rejected" if row.status == "rejected" else "approved",
                decided_by=row.decided_by, role="unknown", reason=None, decided_at=row.decided_at or requested_at,
            ))
        if row.verification_result:
            result = row.verification_result
            stage = result.get("stage")
            kind = "execute" if stage == "execute" else "verify"
            passed = result.get("passed") is True
            bind.execute(attempts.insert().values(
                id=uuid.uuid4(), action_id=row.id, kind=kind, actor=row.decided_by or requester,
                started_at=row.executed_at or row.decided_at or requested_at,
                finished_at=row.verified_at or row.executed_at or row.decided_at or requested_at,
                outcome="passed" if passed else "failed", result=result, error=result.get("error"),
            ))
        if row.status in APPLIED and key is not None:
            taken = bind.execute(sa.select(locks.c.resource_key).where(locks.c.resource_key == key)).first()
            if taken is None:
                bind.execute(locks.insert().values(
                    resource_key=key, action_id=row.id, acquired_at=row.executed_at or requested_at))


def downgrade() -> None:
    op.drop_table("response_resource_locks")
    op.drop_index("ix_response_attempts_action_id", table_name="response_attempts")
    op.drop_table("response_attempts")
    op.drop_index("ix_response_approvals_action_id", table_name="response_approvals")
    op.drop_table("response_approvals")
    op.drop_index("ix_response_actions_plan_id", table_name="response_actions")
    op.drop_constraint("fk_response_actions_recommendation_id", "response_actions", type_="foreignkey")
    op.drop_constraint("fk_response_actions_plan_id", "response_actions", type_="foreignkey")
    for column in reversed(new_columns()):
        op.drop_column("response_actions", column.name)
    op.drop_index("ix_response_recommendations_incident_id", table_name="response_recommendations")
    op.drop_table("response_recommendations")
    op.drop_index("ix_response_plans_incident_id", table_name="response_plans")
    op.drop_table("response_plans")
