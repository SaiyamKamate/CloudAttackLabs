"""Request and response bodies for Target Management. Secrets are write-only."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Secret = Annotated[str, StringConstraints(min_length=32, max_length=256)]
SecretValue = Annotated[str, StringConstraints(min_length=1, max_length=256)]


class TargetCreate(BaseModel):
    """Register a target. Which `config` settings and `secrets` are needed depends on `kind`
    (GET /targets/connectors lists them). For a ShopCloud, `integration_key` and
    `control_token` may also be given at the top level, as before."""

    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-z0-9][a-z0-9-]{1,39}$")]
    kind: Annotated[str, StringConstraints(strip_whitespace=True, max_length=32)] = "shopcloud"
    base_url: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    integration_key: Optional[Secret] = Field(default=None, description="ShopCloud's INTEGRATION_KEY. Never returned.")
    control_token: Optional[Annotated[str, StringConstraints(min_length=8, max_length=256)]] = Field(
        default=None, description="ShopCloud's LAB_CONTROL_TOKEN (X-Lab-Token). Never returned."
    )
    secrets: dict[Annotated[str, StringConstraints(max_length=64)], SecretValue] = Field(
        default_factory=dict, max_length=10, description="The connector's secret fields. Never returned."
    )
    config: dict[Annotated[str, StringConstraints(max_length=64)], Any] = Field(default_factory=dict, max_length=20)
    criticality: str = "medium"


class AuthorizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_ids: list[Annotated[str, StringConstraints(max_length=64)]] = Field(min_length=1, max_length=10)
    duration_minutes: int = 30
    # Ignored: the authorization is recorded under the logged-in user. Accepted for older clients.
    authorized_by: Optional[Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)]] = None
    acknowledgement: bool
    max_runs: int = Field(default=3, ge=1, le=10)


class AuthorizationOut(BaseModel):
    id: UUID
    scenario_ids: list[str]
    status: str          # active | revoked | expired (expired also covers a used-up run budget)
    authorized_by: str
    acknowledgement: str
    max_runs: int
    runs_used: int
    created_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime]


class CapabilityOut(BaseModel):
    capability: str      # connection | telemetry | scenario:<id> | response:<action>
    status: str          # supported | unverified | unsupported
    reason: str


class TelemetrySourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    kind: str
    description: str
    status: str
    enabled: bool
    last_success_at: Optional[datetime]
    last_error: Optional[str]


class TargetOut(BaseModel):
    """A registered target. There are deliberately no secret fields here."""

    id: UUID
    name: str
    kind: str
    connection_method: str
    base_url: str
    resolved_ip: str
    port: int
    status: str
    instance_id: Optional[str]
    app_version: Optional[str]
    capabilities: Optional[list[str]]          # the features the target itself reported
    verified_at: Optional[datetime]
    telemetry_verified_at: Optional[datetime]
    criticality: str
    health_status: Optional[str]
    last_health_at: Optional[datetime]
    last_health_error: Optional[str]
    lab_id: UUID
    created_at: datetime
    active_authorization: Optional[AuthorizationOut]


class TargetDetail(TargetOut):
    config: dict[str, Any]
    authorizations: list[AuthorizationOut]
    capability_checks: list[CapabilityOut]     # what CloudAttackLab may do with it, and why
    telemetry_sources: list[TelemetrySourceOut]
    url_allowed: bool             # the stored URL still passes the policy now
    url_error: Optional[str]
