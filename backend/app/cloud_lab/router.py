"""API for the AWS IAM lab's experiment authorizations.

Reading needs any role. Granting needs `admin`. Revoking needs `operator`: it only
reduces what may happen. Account ids are never returned in full.
"""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy.orm import Session

from ..auth.deps import get_current_user, require_admin, require_operator
from ..config import Settings, get_settings
from ..db import get_session
from ..errors import ApiError
from ..models import CloudExperimentAuthorization, User
from . import constants as c
from .authorization import CloudLabService, aware, effective_status

router = APIRouter(prefix="/cloud-labs", tags=["cloud-labs"])


def get_cloud_lab_service(
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
    user: User = Depends(get_current_user),
) -> CloudLabService:
    return CloudLabService(session, settings, actor=user.username)


class CloudAuthorizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: Annotated[str, StringConstraints(strip_whitespace=True, max_length=12)]
    region: Annotated[str, StringConstraints(strip_whitespace=True, max_length=32)]
    role_path: Annotated[str, StringConstraints(max_length=64)]
    role_name: Annotated[str, StringConstraints(max_length=64)]
    scenario_ids: list[Annotated[str, StringConstraints(max_length=64)]] = Field(min_length=1, max_length=5)
    duration_minutes: int = c.MAX_AUTHORIZATION_MINUTES
    max_runs: int = 1
    max_attempts: int = c.DEFAULT_ATTEMPTS
    acknowledgement: bool


class CloudAuthorizationRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Optional[Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]] = None


class CloudAuthorizationOut(BaseModel):
    id: UUID
    lab_id: UUID
    status: str
    account: str          # masked: last four digits only
    region: str
    role: str
    scenario_ids: list[str]
    max_runs: int
    runs_used: int
    max_attempts: int
    scope_fingerprint: str
    acknowledgement: str
    granted_by: str
    created_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime]
    revoked_by: Optional[str]
    revoke_reason: Optional[str]


class CloudLabOut(BaseModel):
    enabled: bool
    live_operations: bool
    lab_id: Optional[UUID]
    name: str
    environment: str
    role: str
    scenarios: list[str]
    limits: dict[str, int]
    active_authorization: Optional[CloudAuthorizationOut]


def authorization_out(row: CloudExperimentAuthorization) -> CloudAuthorizationOut:
    return CloudAuthorizationOut(
        id=row.id, lab_id=row.lab_id, status=effective_status(row), account=c.mask_account(row.account_id),
        region=row.region, role=f"{row.role_path}{row.role_name}", scenario_ids=list(row.scenario_ids),
        max_runs=row.max_runs, runs_used=row.runs_used, max_attempts=row.max_attempts,
        scope_fingerprint=row.scope_fingerprint, acknowledgement=row.acknowledgement, granted_by=row.granted_by,
        created_at=aware(row.created_at), expires_at=aware(row.expires_at), revoked_at=aware(row.revoked_at),
        revoked_by=row.revoked_by, revoke_reason=row.revoke_reason,
    )


def _check_lab(service: CloudLabService, lab_id: UUID) -> None:
    lab = service.find_lab()
    if lab is None or lab.id != lab_id:
        raise ApiError(404, "lab_not_found", f"No AWS IAM lab with id {lab_id}.")


@router.get("/aws-iam", response_model=CloudLabOut)
def get_aws_iam_lab(service: CloudLabService = Depends(get_cloud_lab_service)):
    """The lab's switches, fixed scope and current authorization. Creates nothing."""
    lab = service.find_lab()
    active = service.active()
    return CloudLabOut(
        enabled=service.aws.enabled, live_operations=service.aws.live_operations,
        lab_id=lab.id if lab else None, name=c.LAB_NAME, environment=c.LAB_ENVIRONMENT,
        role=f"{c.ROLE_PATH}{c.ROLE_NAME}", scenarios=list(c.SCENARIOS),
        limits={
            "max_authorization_minutes": c.MAX_AUTHORIZATION_MINUTES, "max_runs": c.MAX_RUNS,
            "max_attempts": c.MAX_ATTEMPTS, "min_minutes_to_start": c.MIN_MINUTES_TO_START,
        },
        active_authorization=authorization_out(active) if active else None,
    )


@router.post("/aws-iam", response_model=CloudLabOut, status_code=201, dependencies=[Depends(require_admin)])
def create_aws_iam_lab(service: CloudLabService = Depends(get_cloud_lab_service)):
    """Create the lab row (database only; nothing is sent to AWS). Idempotent."""
    service.lab()
    service.session.commit()
    return get_aws_iam_lab(service)


@router.get("/{lab_id}/authorizations", response_model=list[CloudAuthorizationOut])
def list_authorizations(lab_id: UUID, service: CloudLabService = Depends(get_cloud_lab_service)):
    _check_lab(service, lab_id)
    return [authorization_out(row) for row in service.list()]


@router.post("/{lab_id}/authorizations", response_model=CloudAuthorizationOut, status_code=201)
def grant_authorization(
    lab_id: UUID, body: CloudAuthorizationCreate,
    service: CloudLabService = Depends(get_cloud_lab_service), user: User = Depends(require_admin),
):
    _check_lab(service, lab_id)
    row = service.grant(
        account_id=body.account_id, region=body.region, role_path=body.role_path, role_name=body.role_name,
        scenario_ids=list(body.scenario_ids), duration_minutes=body.duration_minutes, max_runs=body.max_runs,
        max_attempts=body.max_attempts, acknowledgement=body.acknowledgement, granted_by=user.username,
    )
    return authorization_out(row)


@router.post("/{lab_id}/authorizations/{authorization_id}/revoke", response_model=CloudAuthorizationOut)
def revoke_authorization(
    lab_id: UUID, authorization_id: UUID, body: Optional[CloudAuthorizationRevoke] = None,
    service: CloudLabService = Depends(get_cloud_lab_service), user: User = Depends(require_operator),
):
    _check_lab(service, lab_id)
    row = service.get(authorization_id)
    if row.lab_id != lab_id:
        raise ApiError(404, "authorization_not_found", f"No AWS lab authorization with id {authorization_id}.")
    return authorization_out(service.revoke(authorization_id, revoked_by=user.username,
                                            reason=body.reason if body else None))
