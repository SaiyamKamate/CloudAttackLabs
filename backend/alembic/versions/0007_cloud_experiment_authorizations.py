"""D4: experiment authorizations for the AWS IAM lab

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-10 12:00:00.000000

- cloud_experiment_authorizations: new table. One admin-granted, time-boxed
  authorization per row for the AWS IAM lab (one allow-listed account and region,
  the lab's fixed IAM role, named scenarios, a run budget and an attempt limit).
- A partial unique index keeps at most one `active` row per lab.

Additive: no existing table or row changes. The downgrade drops the table.
(0008 is reserved for the Phase 4 design.)
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: Union[str, None] = "0006"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "cloud_experiment_authorizations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("lab_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("account_id", sa.String(length=12), nullable=False),
        sa.Column("region", sa.String(length=32), nullable=False),
        sa.Column("role_path", sa.String(length=64), nullable=False),
        sa.Column("role_name", sa.String(length=64), nullable=False),
        sa.Column("scenario_ids", sa.JSON(), nullable=False),
        sa.Column("max_runs", sa.Integer(), nullable=False),
        sa.Column("runs_used", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("scope_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("acknowledgement", sa.Text(), nullable=False),
        sa.Column("granted_by", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(length=64), nullable=True),
        sa.Column("revoke_reason", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["lab_id"], ["labs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_cloud_authorizations_one_active",
        "cloud_experiment_authorizations",
        ["lab_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
        sqlite_where=sa.text("status = 'active'"),
    )


def downgrade() -> None:
    op.drop_index("uq_cloud_authorizations_one_active", table_name="cloud_experiment_authorizations")
    op.drop_table("cloud_experiment_authorizations")
