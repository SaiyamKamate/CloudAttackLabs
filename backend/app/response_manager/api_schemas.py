"""Response bodies for the response-action and audit endpoints."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ApprovalOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    decision: str              # approved, rejected or overridden
    decided_by: str
    role: str
    reason: Optional[str]
    preview_fingerprint: Optional[str]
    decided_at: datetime


class AttemptOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    kind: str                  # execute, verify, rollback, verify_rollback
    actor: str
    started_at: datetime
    finished_at: Optional[datetime]
    outcome: Optional[str]     # succeeded, failed, passed, inconclusive, interrupted
    result: Optional[dict[str, Any]]
    error: Optional[str]


class ResponseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID
    action: str
    parameters: dict[str, Any]
    status: str
    requested_at: datetime
    decided_at: Optional[datetime]
    decided_by: Optional[str]
    executed_at: Optional[datetime]
    verified_at: Optional[datetime]
    verification_result: Optional[dict[str, Any]]
    # --- Phase 3 (all optional; older responses were backfilled by migration 0006) ---
    plan_id: Optional[UUID] = None
    sequence: Optional[int] = None
    depends_on: Optional[list[str]] = None
    adapter: Optional[str] = None
    target_ref: Optional[dict[str, Any]] = None
    resource_key: Optional[str] = None
    requested_by: Optional[str] = None
    impact: Optional[dict[str, Any]] = None       # the preview shown before approval
    impact_fingerprint: Optional[str] = None
    pre_state: Optional[dict[str, Any]] = None    # captured right before execution
    expires_at: Optional[datetime] = None
    rolled_back_at: Optional[datetime] = None
    rollback_result: Optional[dict[str, Any]] = None
    approvals: list[ApprovalOut] = []
    attempts: list[AttemptOut] = []


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    actor: str
    action: str
    object_type: str
    object_id: Optional[str]
    detail: Optional[dict[str, Any]]
