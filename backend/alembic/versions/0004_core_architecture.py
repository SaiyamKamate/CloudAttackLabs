"""Phase 1: dashboard users and sessions, encrypted target secrets, connectors, event schema 1.1

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-30 12:00:00.000000

- users: role, is_active, last_login_at, failed_logins, locked_until; new user_sessions.
- targets: connection_method, config, criticality, is_lab and health columns.
- target_secrets: the integration key and control token move here, encrypted
  with the platform key (app/secret_store.py), and the plain-text columns are
  dropped. The migration therefore needs the same CAL_SECRET_KEY (or key file)
  the backend uses; in the backend container both are the same.
- target_capabilities, telemetry_sources: verified capabilities and each
  target's telemetry sources (one `shopcloud_feed` per existing ShopCloud).
- events: the optional schema 1.1 columns.

Every existing row is kept. The downgrade decrypts the secrets back into the
plain-text columns before dropping target_secrets.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: Union[str, None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SECRET_NAMES = ("integration_key", "control_token")


def upgrade() -> None:
    from app.secret_store import encrypt
    import uuid
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)

    # --- users and sessions ---------------------------------------------------------
    op.add_column("users", sa.Column("role", sa.String(20), nullable=False, server_default="viewer"))
    op.add_column("users", sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("users", sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("failed_logins", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("users", sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "user_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("csrf_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])

    # --- targets: connector columns ---------------------------------------------------
    op.add_column("targets", sa.Column("connection_method", sa.String(32), nullable=False, server_default="agent"))
    op.add_column("targets", sa.Column("config", sa.JSON(), nullable=True))
    op.add_column("targets", sa.Column("criticality", sa.String(10), nullable=False, server_default="medium"))
    op.add_column("targets", sa.Column("is_lab", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("targets", sa.Column("health_status", sa.String(20), nullable=True))
    op.add_column("targets", sa.Column("last_health_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("targets", sa.Column("last_health_error", sa.Text(), nullable=True))

    op.create_table(
        "target_secrets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("target_id", "name", name="uq_target_secrets_target_name"),
    )
    op.create_index("ix_target_secrets_target_id", "target_secrets", ["target_id"])
    op.create_table(
        "target_capabilities",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("capability", sa.String(80), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("evidence", sa.JSON(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("target_id", "capability", name="uq_target_capabilities_target_cap"),
    )
    op.create_index("ix_target_capabilities_target_id", "target_capabilities", ["target_id"])
    op.create_table(
        "telemetry_sources",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("description", sa.String(200), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("cursor", sa.JSON(), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("target_id", "kind", name="uq_telemetry_sources_target_kind"),
    )
    op.create_index("ix_telemetry_sources_target_id", "telemetry_sources", ["target_id"])

    # --- move the plain-text secrets into target_secrets, encrypted ------------------------
    bind = op.get_bind()
    targets = sa.table(
        "targets",
        sa.column("id", sa.Uuid()), sa.column("kind", sa.String()),
        sa.column("integration_key", sa.Text()), sa.column("control_token", sa.Text()),
        sa.column("telemetry_verified_at", sa.DateTime(timezone=True)),
    )
    secrets_table = sa.table(
        "target_secrets",
        sa.column("id", sa.Uuid()), sa.column("target_id", sa.Uuid()), sa.column("name", sa.String()),
        sa.column("ciphertext", sa.Text()), sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("updated_at", sa.DateTime(timezone=True)),
    )
    sources_table = sa.table(
        "telemetry_sources",
        sa.column("id", sa.Uuid()), sa.column("target_id", sa.Uuid()), sa.column("kind", sa.String()),
        sa.column("description", sa.String()), sa.column("status", sa.String()), sa.column("enabled", sa.Boolean()),
        sa.column("last_success_at", sa.DateTime(timezone=True)), sa.column("created_at", sa.DateTime(timezone=True)),
    )
    for row in bind.execute(sa.select(targets)).mappings().all():
        for name in SECRET_NAMES:
            value = row[name]
            if value:
                bind.execute(secrets_table.insert().values(
                    id=uuid.uuid4(), target_id=row["id"], name=name, ciphertext=encrypt(value),
                    created_at=now, updated_at=now,
                ))
        if row["kind"] == "shopcloud":
            bind.execute(sources_table.insert().values(
                id=uuid.uuid4(), target_id=row["id"], kind="shopcloud_feed",
                description="ShopCloud security events through the signed /integration/v1/events feed",
                status="verified" if row["telemetry_verified_at"] else "unverified", enabled=False,
                last_success_at=row["telemetry_verified_at"], created_at=now,
            ))
    op.drop_column("targets", "integration_key")
    op.drop_column("targets", "control_token")

    # --- events: schema 1.1 ---------------------------------------------------------------
    op.add_column("events", sa.Column("target_id", sa.Uuid(), nullable=True))
    op.add_column("events", sa.Column("provider", sa.String(20), nullable=True))
    op.add_column("events", sa.Column("actor", sa.String(200), nullable=True))
    op.add_column("events", sa.Column("action", sa.String(120), nullable=True))
    op.add_column("events", sa.Column("outcome", sa.String(20), nullable=True))
    op.add_column("events", sa.Column("cloud_account", sa.String(32), nullable=True))
    op.add_column("events", sa.Column("region", sa.String(32), nullable=True))
    op.add_column("events", sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("events", sa.Column("synthetic", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_foreign_key("fk_events_target_id_targets", "events", "targets", ["target_id"], ["id"])
    op.create_index("ix_events_target_id", "events", ["target_id"])


def downgrade() -> None:
    from app.secret_store import decrypt

    op.drop_index("ix_events_target_id", table_name="events")
    op.drop_constraint("fk_events_target_id_targets", "events", type_="foreignkey")
    for column in ("synthetic", "ingested_at", "region", "cloud_account", "outcome", "action", "actor",
                   "provider", "target_id"):
        op.drop_column("events", column)

    # Put the secrets back in plain text (as before 0004), then drop the new tables.
    op.add_column("targets", sa.Column("integration_key", sa.Text(), nullable=True))
    op.add_column("targets", sa.Column("control_token", sa.Text(), nullable=True))
    bind = op.get_bind()
    targets = sa.table(
        "targets", sa.column("id", sa.Uuid()),
        sa.column("integration_key", sa.Text()), sa.column("control_token", sa.Text()),
    )
    secrets_table = sa.table(
        "target_secrets", sa.column("target_id", sa.Uuid()), sa.column("name", sa.String()),
        sa.column("ciphertext", sa.Text()),
    )
    for row in bind.execute(sa.select(secrets_table)).mappings().all():
        if row["name"] in SECRET_NAMES:
            bind.execute(
                targets.update().where(targets.c.id == row["target_id"])
                .values({row["name"]: decrypt(row["ciphertext"])})
            )
    # Targets that 0003 could not have held (no secrets, e.g. a plain HTTP target) get an
    # empty value; they cannot verify without a connector anyway.
    bind.execute(targets.update().where(targets.c.integration_key.is_(None)).values(integration_key=""))
    bind.execute(targets.update().where(targets.c.control_token.is_(None)).values(control_token=""))
    op.alter_column("targets", "integration_key", nullable=False)
    op.alter_column("targets", "control_token", nullable=False)

    op.drop_index("ix_telemetry_sources_target_id", table_name="telemetry_sources")
    op.drop_table("telemetry_sources")
    op.drop_index("ix_target_capabilities_target_id", table_name="target_capabilities")
    op.drop_table("target_capabilities")
    op.drop_index("ix_target_secrets_target_id", table_name="target_secrets")
    op.drop_table("target_secrets")
    for column in ("last_health_error", "last_health_at", "health_status", "is_lab", "criticality", "config",
                   "connection_method"):
        op.drop_column("targets", column)

    op.drop_index("ix_user_sessions_user_id", table_name="user_sessions")
    op.drop_table("user_sessions")
    for column in ("locked_until", "failed_logins", "last_login_at", "is_active", "role"):
        op.drop_column("users", column)
