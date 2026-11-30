"""Target Management endpoints (plan section 6.1; connectors: app/connectors/).

Reading needs any role. Registering, verifying and authorizing experiments need
`admin`; a health check or revoking an authorization (which only reduces what
may happen) needs `operator`.
"""
from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..auth.deps import get_current_user, require_admin, require_operator
from ..config import Settings, get_settings
from ..connectors import registry
from ..db import get_session
from ..models import Target, TargetAuthorization, User
from ..scenario_engine.engine import ScenarioEngine
from ..scenario_engine.router import get_scenario_engine
from .api_schemas import (
    AuthorizationCreate, AuthorizationOut, CapabilityOut, TargetCreate, TargetDetail, TargetOut, TelemetrySourceOut,
)
from .resolve import get_client_factory
from .service import ClientFactory, TargetService, effective_status
from .url_policy import UrlRefused, check_pinned

router = APIRouter(prefix="/targets", tags=["targets"])


def get_target_service(
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
    engine: ScenarioEngine = Depends(get_scenario_engine),
    client_factory: ClientFactory = Depends(get_client_factory),
    user: User = Depends(get_current_user),
) -> TargetService:
    reserved = tuple(settings.lab_targets) + tuple(settings.container_targets)
    return TargetService(
        session, settings, client_factory=client_factory, scenarios=engine.list(), reserved_names=reserved,
        actor=user.username,
    )


def authorization_out(row: TargetAuthorization) -> AuthorizationOut:
    return AuthorizationOut(
        id=row.id,
        scenario_ids=list(row.scenario_ids),
        status=effective_status(row),
        authorized_by=row.authorized_by,
        acknowledgement=row.acknowledgement,
        max_runs=row.max_runs,
        runs_used=row.runs_used,
        created_at=row.created_at,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
    )


def target_out(target: Target, service: TargetService) -> TargetOut:
    active = service.active_authorization(target)
    return TargetOut(
        id=target.id,
        name=target.name,
        kind=target.kind,
        connection_method=target.connection_method or "agent",
        base_url=target.base_url,
        resolved_ip=target.resolved_ip,
        port=target.port,
        status=target.status,
        instance_id=target.instance_id,
        app_version=target.app_version,
        capabilities=target.capabilities,
        verified_at=target.verified_at,
        telemetry_verified_at=target.telemetry_verified_at,
        criticality=target.criticality or "medium",
        health_status=target.health_status,
        last_health_at=target.last_health_at,
        last_health_error=target.last_health_error,
        lab_id=target.lab_id,
        created_at=target.created_at,
        active_authorization=authorization_out(active) if active else None,
    )


def target_detail(target: Target, service: TargetService) -> TargetDetail:
    try:
        check_pinned(
            target.base_url, target.resolved_ip, target.port,
            allowed_cidrs=service.settings.target_allowed_cidrs,
            allowed_ports=service.settings.target_allowed_ports,
        )
        allowed, error = True, None
    except UrlRefused as exc:
        allowed, error = False, str(exc)
    return TargetDetail(
        **target_out(target, service).model_dump(),
        config=dict(target.config or {}),
        authorizations=[authorization_out(a) for a in reversed(target.authorizations)],
        capability_checks=[
            CapabilityOut(capability=c.capability, status=c.status, reason=c.reason)
            for c in service.capabilities(target)
        ],
        telemetry_sources=[TelemetrySourceOut.model_validate(s) for s in target.telemetry_sources],
        url_allowed=allowed,
        url_error=error,
    )


# Plain `def` endpoints: FastAPI runs them in a thread pool, so a slow target
# does not block other requests.
@router.get("/connectors")
def list_connectors():
    """Connection methods (available or planned) and each connector's registration form."""
    return registry.describe()


@router.get("", response_model=list[TargetOut])
def list_targets(service: TargetService = Depends(get_target_service)):
    return [target_out(t, service) for t in service.list()]


@router.post("", response_model=TargetDetail, status_code=201, dependencies=[Depends(require_admin)])
def register_target(body: TargetCreate, service: TargetService = Depends(get_target_service)):
    target = service.register(
        name=body.name, kind=body.kind, base_url=body.base_url,
        integration_key=body.integration_key, control_token=body.control_token,
        secrets=dict(body.secrets), config=dict(body.config), criticality=body.criticality,
    )
    return target_detail(target, service)


@router.get("/{target_id}", response_model=TargetDetail)
def get_target(target_id: UUID, service: TargetService = Depends(get_target_service)):
    return target_detail(service.get(target_id), service)


@router.post("/{target_id}/verify", response_model=TargetDetail, dependencies=[Depends(require_admin)])
def verify_target(target_id: UUID, service: TargetService = Depends(get_target_service)):
    return target_detail(service.verify(target_id), service)


@router.post("/{target_id}/verify-telemetry", response_model=TargetDetail, dependencies=[Depends(require_admin)])
def verify_target_telemetry(target_id: UUID, service: TargetService = Depends(get_target_service)):
    return target_detail(service.verify_telemetry(target_id), service)


@router.post("/{target_id}/health", response_model=TargetDetail, dependencies=[Depends(require_operator)])
def check_target_health(target_id: UUID, service: TargetService = Depends(get_target_service)):
    return target_detail(service.check_health(target_id), service)


@router.post("/{target_id}/authorizations", response_model=AuthorizationOut, status_code=201)
def authorize_target(
    target_id: UUID, body: AuthorizationCreate,
    service: TargetService = Depends(get_target_service), user: User = Depends(require_admin),
):
    row = service.authorize(
        target_id,
        scenario_ids=list(body.scenario_ids),
        duration_minutes=body.duration_minutes,
        authorized_by=user.username,
        acknowledgement=body.acknowledgement,
        max_runs=body.max_runs,
    )
    return authorization_out(row)


@router.post(
    "/{target_id}/authorizations/{authorization_id}/revoke", response_model=AuthorizationOut,
    dependencies=[Depends(require_operator)],
)
def revoke_authorization(
    target_id: UUID, authorization_id: UUID, service: TargetService = Depends(get_target_service)
):
    return authorization_out(service.revoke(target_id, authorization_id))
