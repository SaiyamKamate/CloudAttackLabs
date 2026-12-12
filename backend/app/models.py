"""Database tables (SQLAlchemy 2.0 style) for PostgreSQL.

Status columns are plain strings checked in Python (see the *Status enums),
which keeps early migrations simple.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from sqlalchemy import (
    JSON, BigInteger, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Table, Text, UniqueConstraint, Uuid,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# --- allowed status values ----------------------------------------------------
class LabStatus(str, Enum):
    created = "created"
    starting = "starting"
    running = "running"
    degraded = "degraded"   # stored as running, but Docker shows a lab container down
    stopped = "stopped"
    error = "error"


class RunStatus(str, Enum):
    pending = "pending"
    running = "running"
    completed = "completed"      # the script finished and the expected evidence is all there
    incomplete = "incomplete"    # the script finished, but expected telemetry is missing or requests errored
    failed = "failed"
    cleaned_up = "cleaned_up"


class IncidentStatus(str, Enum):
    open = "open"
    closed = "closed"


class ResponseStatus(str, Enum):
    proposed = "proposed"                  # in a draft plan; nothing is decided or changed yet
    pending_approval = "pending_approval"
    approved = "approved"                  # approved; being executed
    rejected = "rejected"
    executed = "executed"                  # changed on the target; being verified
    verified = "verified"                  # verification passed; the change is in effect
    failed = "failed"                      # execution failed, or verification showed it did not work
    inconclusive = "inconclusive"          # verification could not tell, or an attempt was interrupted
    reverted = "reverted"                  # undone by cleanup or a lab reset
    rolled_back = "rolled_back"            # undone by an explicit rollback, and the restored state was verified
    rollback_failed = "rollback_failed"    # a rollback was attempted but the restored state was not confirmed
    cancelled = "cancelled"                # its plan was cancelled before it ran
    expired = "expired"                    # it waited for approval longer than the policy allows
    skipped = "skipped"                    # an action it depends on did not succeed


# A response whose change may be in effect on the target (it holds its resource lock).
APPLIED_RESPONSE_STATUSES = (
    ResponseStatus.executed.value,
    ResponseStatus.verified.value,
    ResponseStatus.inconclusive.value,
    ResponseStatus.rollback_failed.value,
)


class PlanStatus(str, Enum):
    """A response plan's status, always derived from its actions (app/response/plans.py)."""

    draft = "draft"
    pending_approval = "pending_approval"
    in_progress = "in_progress"
    completed = "completed"                      # every action that ran was verified
    partially_completed = "partially_completed"  # some verified, some failed / inconclusive / skipped
    failed = "failed"                            # nothing was verified
    rejected = "rejected"
    cancelled = "cancelled"


class Role(str, Enum):
    """Dashboard roles. Each role includes everything the roles before it may do."""

    viewer = "viewer"       # read everything
    operator = "operator"   # run scenarios, manage labs, request responses, close incidents
    approver = "approver"   # approve or reject response actions
    admin = "admin"         # targets, experiment authorizations, users

    @property
    def rank(self) -> int:
        return ROLE_ORDER.index(self)


ROLE_ORDER = [Role.viewer, Role.operator, Role.approver, Role.admin]


# --- tables -------------------------------------------------------------------
class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    role: Mapped[str] = mapped_column(String(20), default=Role.viewer.value)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    def has_role(self, needed: "Role") -> bool:
        return self.is_active and Role(self.role).rank >= needed.rank


class UserSession(Base):
    """A dashboard login. Only hashes of the session and CSRF tokens are stored."""

    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    user: Mapped[User] = relationship()


class Lab(Base):
    __tablename__ = "labs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    target: Mapped[str] = mapped_column(String(64), default="shopcloud")
    environment: Mapped[str] = mapped_column(String(32), default="docker")
    status: Mapped[str] = mapped_column(String(20), default=LabStatus.created.value)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    runs: Mapped[list["ScenarioRun"]] = relationship(back_populates="lab")


class ScenarioRun(Base):
    """One execution of a scenario. The scenario definition itself lives in YAML."""

    __tablename__ = "scenario_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    lab_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("labs.id"))
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    scenario_version: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default=RunStatus.pending.value)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    error: Mapped[Optional[str]] = mapped_column(Text)
    summary: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)  # the script's JSON result

    lab: Mapped[Lab] = relationship(back_populates="runs")


class Event(Base):
    """A normalized event. Columns mirror app/schemas/event.py."""

    __tablename__ = "events"

    event_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    scenario_id: Mapped[Optional[str]] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(20))
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    source_ip: Mapped[Optional[str]] = mapped_column(String(45))
    resource: Mapped[str] = mapped_column(String(200))
    message: Mapped[str] = mapped_column(Text)
    raw_event_reference: Mapped[str] = mapped_column(String(300))
    schema_version: Mapped[str] = mapped_column(String(10))
    lab_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("labs.id"))
    run_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("scenario_runs.id"), index=True)
    username: Mapped[Optional[str]] = mapped_column(String(64))
    container_id: Mapped[Optional[str]] = mapped_column(String(80))
    rule_id: Mapped[Optional[str]] = mapped_column(String(120))
    correlation_key: Mapped[Optional[str]] = mapped_column(String(200), index=True)
    raw: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)  # copy of the original record, as evidence
    # --- schema 1.1: provider-neutral context (all optional; app/schemas/event.py) ---
    target_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("targets.id"), index=True)
    provider: Mapped[Optional[str]] = mapped_column(String(20))       # e.g. "local", "aws"
    actor: Mapped[Optional[str]] = mapped_column(String(200))         # the principal, e.g. a user or role ARN
    action: Mapped[Optional[str]] = mapped_column(String(120))        # e.g. "POST /api/login", "iam:AttachUserPolicy"
    outcome: Mapped[Optional[str]] = mapped_column(String(20))        # success | failure | denied | unknown
    cloud_account: Mapped[Optional[str]] = mapped_column(String(32))
    region: Mapped[Optional[str]] = mapped_column(String(32))
    ingested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), default=utcnow)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)   # generated for a test, never real activity


alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", ForeignKey("alerts.id"), primary_key=True),
    Column("event_id", ForeignKey("events.event_id"), primary_key=True),
)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    lab_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("labs.id"))
    run_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("scenario_runs.id"))
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), default=IncidentStatus.open.value)
    # The latest risk assessment (app/risk/), kept here for every existing reader;
    # the full history is in incident_risk_assessments.
    risk_score: Mapped[Optional[int]] = mapped_column(Integer)  # 0-100, explainable
    risk_explanation: Mapped[Optional[str]] = mapped_column(Text)
    risk_level: Mapped[Optional[str]] = mapped_column(String(20))  # a level name from the risk model
    correlation_key: Mapped[Optional[str]] = mapped_column(String(200), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    alerts: Mapped[list["Alert"]] = relationship(back_populates="incident")
    responses: Mapped[list["ResponseAction"]] = relationship(back_populates="incident")
    risk_assessments: Mapped[list["IncidentRiskAssessment"]] = relationship(
        back_populates="incident", order_by="IncidentRiskAssessment.assessed_at"
    )


class RiskTrigger(str, Enum):
    """Why an incident's risk was assessed."""

    new_alert = "new_alert"                    # an alert joined the incident
    response_verified = "response_verified"    # a response was verified as working
    response_reverted = "response_reverted"    # cleanup or a lab reset reverted a response
    response_rolled_back = "response_rolled_back"  # an explicit, verified rollback undid a response
    response_reverified = "response_reverified"    # a re-check changed whether a response is in effect
    manual = "manual"                          # an operator asked for it
    model_changed = "model_changed"            # an admin reassessed open incidents with the current model
    migrated = "migrated"                      # the score from before the history existed (migration 0005)


class IncidentRiskAssessment(Base):
    """One risk assessment of one incident: score, level, every factor, the model version and why."""

    __tablename__ = "incident_risk_assessments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    trigger: Mapped[str] = mapped_column(String(30))
    actor: Mapped[str] = mapped_column(String(64))
    score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(20))
    previous_score: Mapped[Optional[int]] = mapped_column(Integer)
    model_version: Mapped[str] = mapped_column(String(40))
    factors: Mapped[list[dict[str, Any]]] = mapped_column(JSON)  # [{key, points, value, reason}]
    explanation: Mapped[str] = mapped_column(Text)

    incident: Mapped[Incident] = relationship(back_populates="risk_assessments")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    lab_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("labs.id"))
    run_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("scenario_runs.id"))
    incident_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("incidents.id"))
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    first_event_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_event_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    incident: Mapped[Optional[Incident]] = relationship(back_populates="alerts")
    events: Mapped[list[Event]] = relationship(secondary=alert_events)  # the evidence


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"))
    action: Mapped[str] = mapped_column(String(40))
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default=ResponseStatus.pending_approval.value)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[Optional[str]] = mapped_column(String(64))
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verification_result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)

    # --- Phase 3: response engine (app/response/) -------------------------------------------
    plan_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("response_plans.id"), index=True)
    sequence: Mapped[int] = mapped_column(Integer, default=1)
    depends_on: Mapped[Optional[list[str]]] = mapped_column(JSON)       # ids of actions that must be verified first
    stop_on_failure: Mapped[bool] = mapped_column(Boolean, default=True)
    adapter: Mapped[Optional[str]] = mapped_column(String(40))
    target_ref: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)  # what it acts on, never a secret
    resource_key: Mapped[Optional[str]] = mapped_column(String(200))   # the shared setting or object it changes
    requested_by: Mapped[Optional[str]] = mapped_column(String(64))
    recommendation_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("response_recommendations.id"))
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(64))
    impact: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)      # the preview shown before approval
    impact_fingerprint: Mapped[Optional[str]] = mapped_column(String(64))
    pre_state: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)   # captured right before execution
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    rolled_back_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    rollback_result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)

    incident: Mapped[Incident] = relationship(back_populates="responses")
    plan: Mapped[Optional["ResponsePlan"]] = relationship(back_populates="actions")
    approvals: Mapped[list["ResponseApproval"]] = relationship(
        back_populates="action", order_by="ResponseApproval.decided_at"
    )
    attempts: Mapped[list["ResponseAttempt"]] = relationship(
        back_populates="action", order_by="ResponseAttempt.started_at"
    )


class ResponsePlan(Base):
    """The response actions chosen for one incident, run in order."""

    __tablename__ = "response_plans"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    status: Mapped[str] = mapped_column(String(30), default=PlanStatus.draft.value)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    policy_version: Mapped[Optional[str]] = mapped_column(String(40))
    risk_score_at_creation: Mapped[Optional[int]] = mapped_column(Integer)
    risk_level_at_creation: Mapped[Optional[str]] = mapped_column(String(20))
    cancelled_by: Mapped[Optional[str]] = mapped_column(String(64))
    cancel_reason: Mapped[Optional[str]] = mapped_column(Text)

    actions: Mapped[list[ResponseAction]] = relationship(back_populates="plan", order_by="ResponseAction.sequence")


class ResponseRecommendation(Base):
    """One recommended action for an incident, with why and what it would do. Never executed by itself."""

    __tablename__ = "response_recommendations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    action: Mapped[str] = mapped_column(String(40))
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    priority: Mapped[int] = mapped_column(Integer, default=0)
    rule_id: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    benefit: Mapped[str] = mapped_column(Text)
    side_effects: Mapped[str] = mapped_column(Text)
    reversible: Mapped[bool] = mapped_column(Boolean, default=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=True)
    blocked_reason: Mapped[Optional[str]] = mapped_column(Text)
    policy_version: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ResponseApproval(Base):
    """One decision on one response action: approved, rejected or overridden (an admin's own request)."""

    __tablename__ = "response_approvals"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("response_actions.id"), index=True)
    decision: Mapped[str] = mapped_column(String(20))
    decided_by: Mapped[str] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String(20))
    reason: Mapped[Optional[str]] = mapped_column(Text)
    preview_fingerprint: Mapped[Optional[str]] = mapped_column(String(64))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    action: Mapped[ResponseAction] = relationship(back_populates="approvals")


class ResponseAttempt(Base):
    """One execute, verify, rollback or verify_rollback attempt, with what was sent and what came back."""

    __tablename__ = "response_attempts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("response_actions.id"), index=True)
    kind: Mapped[str] = mapped_column(String(20))
    actor: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    outcome: Mapped[Optional[str]] = mapped_column(String(20))  # succeeded, failed, passed, inconclusive, interrupted
    result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    error: Mapped[Optional[str]] = mapped_column(Text)

    action: Mapped[ResponseAction] = relationship(back_populates="attempts")


class ResponseResourceLock(Base):
    """The response action whose change is in effect on one shared setting or object."""

    __tablename__ = "response_resource_locks"

    resource_key: Mapped[str] = mapped_column(String(200), primary_key=True)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("response_actions.id"))
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TargetStatus(str, Enum):
    registered = "registered"   # stored; nothing has been sent to it yet
    verified = "verified"       # /health answered and the integration handshake proved the key
    disabled = "disabled"


class AuthorizationStatus(str, Enum):
    active = "active"
    revoked = "revoked"
    expired = "expired"         # computed when read: an active row whose expires_at has passed


class Target(Base):
    """An application registered by URL (V1: kind "shopcloud" only), run outside CloudAttackLab.

    Registering one also creates its lab row (environment "external"), which holds
    its runs, events, alerts and incidents like any other lab.
    """

    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(32))
    base_url: Mapped[str] = mapped_column(String(300))       # normalized, built from the pinned address
    resolved_ip: Mapped[str] = mapped_column(String(45))     # the address the URL policy approved
    port: Mapped[int] = mapped_column(Integer)
    # How CloudAttackLab connects: "agent" (an integration API such as ShopCloud's), "http".
    # The connector for `kind` decides what each method can do (app/connectors/).
    connection_method: Mapped[str] = mapped_column(String(32), default="agent")
    config: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)   # non-secret, connector-specific
    criticality: Mapped[str] = mapped_column(String(10), default="medium")  # used by the risk engine (phase 2)
    is_lab: Mapped[bool] = mapped_column(Boolean, default=True)      # only lab systems may ever be attacked
    health_status: Mapped[Optional[str]] = mapped_column(String(20))
    last_health_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_health_error: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default=TargetStatus.registered.value)
    instance_id: Mapped[Optional[str]] = mapped_column(String(64))
    app_version: Mapped[Optional[str]] = mapped_column(String(32))
    capabilities: Mapped[Optional[list[str]]] = mapped_column(JSON)
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    telemetry_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    lab_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("labs.id"), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    lab: Mapped[Lab] = relationship()
    authorizations: Mapped[list["TargetAuthorization"]] = relationship(
        back_populates="target", order_by="TargetAuthorization.created_at"
    )
    secrets: Mapped[list["TargetSecret"]] = relationship(
        back_populates="target", cascade="all, delete-orphan", order_by="TargetSecret.name"
    )
    capability_rows: Mapped[list["TargetCapability"]] = relationship(
        back_populates="target", cascade="all, delete-orphan", order_by="TargetCapability.capability"
    )
    telemetry_sources: Mapped[list["TelemetrySourceRecord"]] = relationship(
        back_populates="target", cascade="all, delete-orphan", order_by="TelemetrySourceRecord.kind"
    )

    # --- secrets, encrypted in target_secrets (app/secret_store.py) --------------
    def get_secret(self, name: str) -> Optional[str]:
        from .secret_store import decrypt

        row = next((s for s in self.secrets if s.name == name), None)
        return decrypt(row.ciphertext) if row is not None else None

    def set_secret(self, name: str, value: str) -> None:
        from .secret_store import encrypt

        row = next((s for s in self.secrets if s.name == name), None)
        if row is None:
            self.secrets.append(TargetSecret(name=name, ciphertext=encrypt(value)))
        else:
            row.ciphertext = encrypt(value)
            row.updated_at = utcnow()

    @property
    def integration_key(self) -> Optional[str]:
        return self.get_secret("integration_key")

    @integration_key.setter
    def integration_key(self, value: str) -> None:
        self.set_secret("integration_key", value)

    @property
    def control_token(self) -> Optional[str]:
        return self.get_secret("control_token")

    @control_token.setter
    def control_token(self, value: str) -> None:
        self.set_secret("control_token", value)


class TargetSecret(Base):
    """One secret of a target, encrypted with the platform key. Never returned by the API."""

    __tablename__ = "target_secrets"
    __table_args__ = (UniqueConstraint("target_id", "name", name="uq_target_secrets_target_name"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    ciphertext: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target: Mapped["Target"] = relationship(back_populates="secrets")


class CapabilityStatus(str, Enum):
    supported = "supported"       # verified: the target and the connector both support it
    unsupported = "unsupported"   # known not to work, with a reason
    unverified = "unverified"     # possible with this connector, not proven yet


class TargetCapability(Base):
    """What a target can do with CloudAttackLab, verified rather than assumed."""

    __tablename__ = "target_capabilities"
    __table_args__ = (UniqueConstraint("target_id", "capability", name="uq_target_capabilities_target_cap"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    capability: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(20), default=CapabilityStatus.unverified.value)
    reason: Mapped[Optional[str]] = mapped_column(Text)
    evidence: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target: Mapped["Target"] = relationship(back_populates="capability_rows")


class TelemetrySourceRecord(Base):
    """A telemetry source of a target: what it is and whether it was last seen working.

    Collection itself still happens during runs (see known limitations);
    `enabled`/`cursor` are kept for continuous collection.
    """

    __tablename__ = "telemetry_sources"
    __table_args__ = (UniqueConstraint("target_id", "kind", name="uq_telemetry_sources_target_kind"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(40))          # e.g. "shopcloud_feed"
    description: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), default="unverified")  # unverified | verified | failed
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)          # continuous collection, opt-in
    cursor: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target: Mapped["Target"] = relationship(back_populates="telemetry_sources")


class TargetAuthorization(Base):
    """Explicit, scoped and time-boxed permission to run scenarios against a target."""

    __tablename__ = "target_authorizations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id"))
    scenario_ids: Mapped[list[str]] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(20), default=AuthorizationStatus.active.value)
    authorized_by: Mapped[str] = mapped_column(String(64))
    acknowledgement: Mapped[str] = mapped_column(Text)
    max_runs: Mapped[int] = mapped_column(Integer, default=3)
    runs_used: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    target: Mapped[Target] = relationship(back_populates="authorizations")


class CloudExperimentAuthorization(Base):
    """Explicit, scoped and time-boxed permission to run scenarios in the AWS IAM lab.

    Granted by an admin for one allow-listed account and region, the lab's one fixed
    IAM role, named scenarios, a run budget and an attempt limit. Each run must echo
    `scope_fingerprint` and be started by someone other than `granted_by`. At most one
    row per lab has status `active` (partial unique index); an active row whose time
    or runs are used up counts as expired when read, and is marked so before a new grant.
    The full account id is kept only here; everywhere else it is masked.
    """

    __tablename__ = "cloud_experiment_authorizations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    lab_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("labs.id"))
    status: Mapped[str] = mapped_column(String(20), default=AuthorizationStatus.active.value)
    account_id: Mapped[str] = mapped_column(String(12))
    region: Mapped[str] = mapped_column(String(32))
    role_path: Mapped[str] = mapped_column(String(64))
    role_name: Mapped[str] = mapped_column(String(64))
    scenario_ids: Mapped[list[str]] = mapped_column(JSON)
    max_runs: Mapped[int] = mapped_column(Integer)
    runs_used: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer)
    scope_fingerprint: Mapped[str] = mapped_column(String(64))
    acknowledgement: Mapped[str] = mapped_column(Text)
    granted_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[Optional[str]] = mapped_column(String(64))
    revoke_reason: Mapped[Optional[str]] = mapped_column(Text)

    __table_args__ = (
        Index(
            "uq_cloud_authorizations_one_active", "lab_id", unique=True,
            postgresql_where=text("status = 'active'"), sqlite_where=text("status = 'active'"),
        ),
    )


class AuditLog(Base):
    """Scenario runs, approvals, response actions and cleanup (guide section 13)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    object_type: Mapped[str] = mapped_column(String(40))
    object_id: Mapped[Optional[str]] = mapped_column(String(64))
    detail: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)


Index("ix_events_type_time", Event.event_type, Event.timestamp)
Index("ix_target_authorizations_lookup", TargetAuthorization.target_id, TargetAuthorization.status)
