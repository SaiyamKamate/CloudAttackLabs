"""Target Management: register, verify, verify telemetry, check health, authorize, revoke.

Registration and authorization are separate steps (plan section 11):

    registered --verify--> verified --verify telemetry--> (telemetry verified) --authorize--> runs allowed

What each step sends, and what a verified target can do, depends on its
connector (app/connectors/): the ShopCloud integration, or a plain HTTP
application. This service keeps the parts common to all of them:

- Registering checks the URL against the policy and sends nothing. Secrets are
  checked against the connector's fields and stored encrypted (target_secrets).
- Verifying asks the connector to prove the connection (for ShopCloud: GET
  /health and the signed handshake).
- Verifying telemetry asks the connector to prove a fresh record arrives.
- The capability list (connectors/capabilities.py) is recomputed and stored
  after each step. A scenario can only be authorized, and only run, while its
  `scenario:<id>` capability is supported.
- Only an active, unexpired authorization that names the scenario allows
  scenario traffic (checked by the Scenario Engine before every run).

Every step writes an audit row. Secrets never appear in audit rows or answers.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import audit
from ..config import Settings
from ..errors import ApiError
from ..connectors.base import CheckContext, ConnectorError, NotSupported, TargetConnector
from ..connectors.capabilities import CapabilityCheck, evaluate, find
from ..connectors.registry import CONNECTORS, get_connector
from ..models import (
    AuthorizationStatus, Lab, LabStatus, Target, TargetAuthorization, TargetCapability, TargetStatus,
    TelemetrySourceRecord,
)
from ..schemas.scenario import ScenarioDefinition
from ..secret_store import SecretStoreError
from .integration_client import IntegrationClient, IntegrationError, Pinned
from .url_policy import UrlRefused, check_pinned, check_url

EXTERNAL = "external"  # labs.environment of a registered target's lab
CRITICALITIES = ("low", "medium", "high", "critical")

ClientFactory = Callable[[Target, Settings], IntegrationClient]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite returns naive datetimes; they are UTC."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def effective_status(authorization: TargetAuthorization, now: Optional[datetime] = None) -> str:
    now = now or utcnow()
    if authorization.status == AuthorizationStatus.active.value and aware(authorization.expires_at) <= now:
        return AuthorizationStatus.expired.value
    if authorization.status == AuthorizationStatus.active.value and authorization.runs_used >= authorization.max_runs:
        return AuthorizationStatus.expired.value
    return authorization.status


def acknowledgement_text(base_url: str, scenario_ids: list[str], expires_at: datetime) -> str:
    return (
        f"I confirm that {base_url} is a lab system I control, and I authorize CloudAttackLab to run "
        f"{', '.join(scenario_ids)} against it until {expires_at.isoformat(timespec='seconds')}."
    )


def pinned_of(target: Target) -> Pinned:
    return Pinned(base_url=target.base_url, ip=target.resolved_ip, port=target.port)


def make_rechecker(settings: Settings) -> Callable[[Pinned], None]:
    def recheck(pinned: Pinned) -> None:
        check_pinned(
            pinned.base_url, pinned.ip, pinned.port,
            allowed_cidrs=settings.target_allowed_cidrs, allowed_ports=settings.target_allowed_ports,
        )

    return recheck


def default_client_factory(target: Target, settings: Settings) -> IntegrationClient:
    return IntegrationClient(
        pinned_of(target),
        target.integration_key or "",
        recheck=make_rechecker(settings),
        timeout_seconds=settings.integration_timeout_seconds,
    )


class TargetService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        client_factory: ClientFactory = default_client_factory,
        scenario_kinds: Optional[dict[str, str]] = None,  # scenario id -> its target kind
        scenarios: Optional[list[ScenarioDefinition]] = None,  # the catalogue, for capabilities
        reserved_names: tuple[str, ...] = (),
        actor: str = audit.ANONYMOUS_ACTOR,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.session = session
        self.settings = settings
        self.client_factory = client_factory
        self.scenarios = list(scenarios or [])
        if scenario_kinds is None:
            scenario_kinds = {s.id: s.target for s in self.scenarios if s.type == "application"}
        self.scenario_kinds = scenario_kinds
        self.reserved_names = reserved_names
        self.actor = actor
        self._sleep = sleep
        self._clock = clock

    # --- read -----------------------------------------------------------------
    def list(self) -> list[Target]:
        return list(self.session.scalars(select(Target).order_by(Target.created_at)))

    def get(self, target_id: uuid.UUID) -> Target:
        target = self.session.get(Target, target_id)
        if target is None:
            raise ApiError(404, "target_not_found", f"No target with id {target_id}.")
        return target

    def connector(self, target: Target) -> TargetConnector:
        connector = get_connector(target.kind)
        if connector is None:
            raise ApiError(409, "unsupported_kind", f"No connector for target kind '{target.kind}'.")
        return connector

    def capabilities(self, target: Target) -> list[CapabilityCheck]:
        return evaluate(target, get_connector(target.kind), self.scenarios)

    # --- register ---------------------------------------------------------------
    def register(
        self,
        *,
        name: str,
        kind: str,
        base_url: str,
        integration_key: Optional[str] = None,
        control_token: Optional[str] = None,
        secrets: Optional[dict[str, str]] = None,
        config: Optional[dict] = None,
        criticality: str = "medium",
    ) -> Target:
        connector = get_connector(kind)
        if connector is None:
            raise ApiError(
                422, "unsupported_kind",
                f"There is no connector for '{kind}'. Available: {', '.join(sorted(CONNECTORS))}.",
            )
        if name in self.reserved_names:
            raise ApiError(409, "target_name_taken", f"'{name}' is the name of a built-in lab target; choose another.")
        if criticality not in CRITICALITIES:
            raise ApiError(422, "invalid_criticality", f"criticality must be one of: {', '.join(CRITICALITIES)}.")
        secret_values = dict(secrets or {})
        if integration_key is not None:
            secret_values["integration_key"] = integration_key
        if control_token is not None:
            secret_values["control_token"] = control_token
        secret_values = _check_secrets(connector, secret_values)
        try:
            clean_config = connector.validate_config(dict(config or {}))
        except ConnectorError as exc:
            raise ApiError(422, "invalid_config", str(exc)) from None
        try:
            approved = check_url(
                base_url,
                allowed_cidrs=self.settings.target_allowed_cidrs,
                allowed_ports=self.settings.target_allowed_ports,
            )
        except UrlRefused as exc:
            # Refusals are audited too: an attempt to register a forbidden URL is worth seeing.
            audit.record(
                self.session, actor=self.actor, action="target.register_refused", object_type="target",
                detail={"name": name, "kind": kind, "base_url": base_url[:300], "reason": str(exc)},
            )
            self.session.commit()
            raise ApiError(422, "url_refused", f"{base_url} is refused: {exc}.") from None

        lab = Lab(name=f"{name} (external)", target=name, environment=EXTERNAL, status=LabStatus.created.value)
        target = Target(
            name=name,
            kind=kind,
            connection_method=connector.connection_method,
            config=clean_config or None,
            criticality=criticality,
            is_lab=True,
            base_url=approved.base_url,
            resolved_ip=approved.ip,
            port=approved.port,
            status=TargetStatus.registered.value,
            lab=lab,
        )
        try:
            for secret_name, value in secret_values.items():
                target.set_secret(secret_name, value)
        except SecretStoreError as exc:
            raise ApiError(500, "secret_store_unavailable", str(exc)) from None
        for spec in connector.telemetry_sources():
            target.telemetry_sources.append(TelemetrySourceRecord(kind=spec.kind, description=spec.description))
        self.session.add_all([lab, target])
        try:
            self.session.flush()
        except IntegrityError:
            self.session.rollback()
            raise ApiError(409, "target_name_taken", f"A target or lab named '{name}' already exists.") from None
        self._store_capabilities(target)
        self._audit(target, "target.registered", {
            "name": name, "kind": kind, "connection_method": connector.connection_method,
            "base_url": approved.base_url, "resolved_ip": approved.ip, "port": approved.port,
            "lab_id": str(lab.id), "config": clean_config, "criticality": criticality,
            "secrets_stored": len(secret_values),  # a count only: never names or values
        })
        self.session.commit()
        return target

    # --- verify the connection -----------------------------------------------------
    def verify(self, target_id: uuid.UUID) -> Target:
        target = self._usable(target_id)
        connector = self.connector(target)
        try:
            identity = connector.verify_connection(target, self._context(target))
        except (ConnectorError, IntegrationError, SecretStoreError) as exc:
            target.status = TargetStatus.registered.value
            target.telemetry_verified_at = None
            target.health_status = "unreachable"
            target.last_health_at = utcnow()
            target.last_health_error = str(exc)
            target.lab.status = LabStatus.error.value  # no run can start until it verifies again
            self._store_capabilities(target)
            self._audit(target, "target.verify_failed", {"error": str(exc)})
            self.session.commit()
            raise ApiError(502, "handshake_failed", f"Connection check failed: {exc}") from None

        if target.instance_id and identity.instance_id and target.instance_id != identity.instance_id:
            # Another instance answers now: its telemetry must be verified again.
            target.telemetry_verified_at = None
        target.status = TargetStatus.verified.value
        target.instance_id = identity.instance_id
        target.app_version = identity.app_version
        target.capabilities = list(identity.features)
        target.verified_at = utcnow()
        target.health_status = "healthy"
        target.last_health_at = target.verified_at
        target.last_health_error = None
        # The lab row shows the target as running while it answers and proves its identity.
        target.lab.status = LabStatus.running.value
        self._store_capabilities(target)
        self._audit(target, "target.verified", {
            "instance_id": target.instance_id, "app_version": target.app_version,
            "capabilities": target.capabilities, **identity.evidence,
        })
        self.session.commit()
        return target

    # --- verify telemetry -------------------------------------------------------------
    def verify_telemetry(self, target_id: uuid.UUID) -> Target:
        target = self._usable(target_id)
        connector = self.connector(target)
        if not connector.telemetry_sources():
            raise ApiError(
                409, "telemetry_not_supported",
                f"Telemetry is not supported: {connector.telemetry_unsupported_reason()}.",
            )
        if target.status != TargetStatus.verified.value:
            raise ApiError(409, "not_verified", "Verify the connection first.")
        try:
            evidence = connector.verify_telemetry(target, self._context(target))
        except NotSupported as exc:
            raise ApiError(409, "telemetry_not_supported", f"Telemetry is not supported: {exc}.") from None
        except (ConnectorError, IntegrationError, SecretStoreError) as exc:
            target.telemetry_verified_at = None
            self._mark_sources(target, "failed", str(exc))
            self._store_capabilities(target)
            self._audit(target, "target.telemetry_verify_failed", {"error": str(exc)})
            self.session.commit()
            raise ApiError(502, "telemetry_check_failed", f"Telemetry check failed: {exc}") from None
        target.telemetry_verified_at = utcnow()
        self._mark_sources(target, "verified", None)
        self._store_capabilities(target)
        self._audit(target, "target.telemetry_verified", evidence)
        self.session.commit()
        return target

    # --- health ------------------------------------------------------------------------
    def check_health(self, target_id: uuid.UUID) -> Target:
        """One health request (no authentication, no scenario traffic). Audited only when it changes."""
        target = self._usable(target_id)
        connector = self.connector(target)
        try:
            result = connector.health(target, self._context(target))
        except (ConnectorError, IntegrationError, SecretStoreError) as exc:
            healthy, error = False, str(exc)
        else:
            healthy = result.healthy
            error = None if healthy else (result.error or f"HTTP {result.status_code}")
        before = target.health_status
        target.health_status = "healthy" if healthy else "unreachable"
        target.last_health_at = utcnow()
        target.last_health_error = error
        if before != target.health_status:
            self._audit(target, "target.health_changed", {"from": before, "to": target.health_status, "error": error})
        self.session.commit()
        return target

    # --- authorize -------------------------------------------------------------------------
    def authorize(
        self,
        target_id: uuid.UUID,
        *,
        scenario_ids: list[str],
        duration_minutes: int,
        authorized_by: str,
        acknowledgement: bool,
        max_runs: int,
    ) -> TargetAuthorization:
        target = self._usable(target_id)
        connector = self.connector(target)
        if not connector.runs_scenarios:
            raise ApiError(
                409, "scenarios_not_supported",
                f"No scenario can run against a {connector.label} target: there is no target-side support "
                "to confirm and control an experiment.",
            )
        if target.status != TargetStatus.verified.value or target.telemetry_verified_at is None:
            raise ApiError(
                409, "not_verified",
                "Verify the connection and the telemetry integration before authorizing an experiment.",
            )
        if not acknowledgement:
            raise ApiError(422, "acknowledgement_required", "Confirm that this is a lab system you control.")
        if not target.is_lab:
            raise ApiError(409, "not_a_lab", f"Target '{target.name}' is not marked as a lab system.")
        scenario_ids = sorted(set(scenario_ids))
        wrong = [s for s in scenario_ids if self.scenario_kinds.get(s) != target.kind]
        if not scenario_ids or wrong:
            allowed = sorted(s for s, kind in self.scenario_kinds.items() if kind == target.kind)
            raise ApiError(
                422, "scenario_not_allowed",
                f"These scenarios cannot run against a '{target.kind}' target: {', '.join(wrong) or 'none given'}. "
                f"Allowed: {', '.join(allowed) or 'none'}.",
            )
        # Always checked: a service built without the scenario catalogue evaluates no
        # scenario capability, so every requested scenario is refused (fail closed).
        checks = self.capabilities(target)
        missing = []
        for scenario_id in scenario_ids:
            check = find(checks, f"scenario:{scenario_id}")
            if check is None or not check.supported:
                missing.append(f"{scenario_id}: {check.reason if check else 'not evaluated'}")
        if missing:
            raise ApiError(422, "capability_missing", f"The target cannot run: {'; '.join(missing)}.")
        if not 1 <= duration_minutes <= self.settings.target_authorization_max_minutes:
            raise ApiError(
                422, "invalid_duration",
                f"duration_minutes must be from 1 to {self.settings.target_authorization_max_minutes}.",
            )
        current = self.active_authorization(target)
        if current is not None:
            raise ApiError(
                409, "authorization_active",
                f"Authorization {current.id} is active until {aware(current.expires_at).isoformat(timespec='seconds')}; "
                "revoke it first.",
            )
        expires_at = utcnow() + timedelta(minutes=duration_minutes)
        row = TargetAuthorization(
            target=target,
            scenario_ids=scenario_ids,
            status=AuthorizationStatus.active.value,
            authorized_by=authorized_by,
            acknowledgement=acknowledgement_text(target.base_url, scenario_ids, expires_at),
            max_runs=max_runs,
            runs_used=0,
            expires_at=expires_at,
        )
        self.session.add(row)
        self.session.flush()
        self._audit(target, "target.authorized", {
            "authorization_id": str(row.id), "scenario_ids": scenario_ids, "authorized_by": authorized_by,
            "expires_at": expires_at.isoformat(), "max_runs": max_runs, "acknowledgement": row.acknowledgement,
        })
        self.session.commit()
        return row

    def revoke(self, target_id: uuid.UUID, authorization_id: uuid.UUID) -> TargetAuthorization:
        target = self.get(target_id)
        row = self.session.get(TargetAuthorization, authorization_id)
        if row is None or row.target_id != target.id:
            raise ApiError(404, "authorization_not_found", f"No authorization {authorization_id} for this target.")
        if effective_status(row) != AuthorizationStatus.active.value:
            raise ApiError(409, "authorization_not_active", f"Authorization {row.id} is {effective_status(row)}.")
        row.status = AuthorizationStatus.revoked.value
        row.revoked_at = utcnow()
        self._audit(target, "target.authorization_revoked", {"authorization_id": str(row.id)})
        self.session.commit()
        return row

    def active_authorization(self, target: Target) -> Optional[TargetAuthorization]:
        now = utcnow()
        for row in target.authorizations:
            if effective_status(row, now) == AuthorizationStatus.active.value:
                return row
        return None

    # --- internals --------------------------------------------------------------------
    def _usable(self, target_id: uuid.UUID) -> Target:
        target = self.get(target_id)
        if target.status == TargetStatus.disabled.value:
            raise ApiError(409, "target_disabled", f"Target '{target.name}' is disabled.")
        return target

    def _context(self, target: Target) -> CheckContext:
        return CheckContext(client=self.client_factory(target, self.settings), sleep=self._sleep, clock=self._clock)

    def _mark_sources(self, target: Target, status: str, error: Optional[str]) -> None:
        for source in target.telemetry_sources:
            source.status = status
            source.last_error = error
            if status == "verified":
                source.last_success_at = utcnow()

    def _store_capabilities(self, target: Target) -> None:
        """Keep target_capabilities in step with the evaluated list."""
        checks = {c.capability: c for c in self.capabilities(target)}
        rows = {row.capability: row for row in target.capability_rows}
        for name, row in rows.items():
            if name not in checks:
                target.capability_rows.remove(row)
        now = utcnow()
        for name, check in checks.items():
            row = rows.get(name)
            if row is None:
                target.capability_rows.append(TargetCapability(
                    capability=name, status=check.status, reason=check.reason, evidence=check.evidence,
                    updated_at=now,
                ))
            elif (row.status, row.reason) != (check.status, check.reason):
                row.status, row.reason, row.evidence, row.updated_at = check.status, check.reason, check.evidence, now

    def _audit(self, target: Target, action: str, detail: dict) -> None:
        audit.record(
            self.session, actor=self.actor, action=action, object_type="target", object_id=str(target.id),
            detail={"target_name": target.name, **detail},
        )


def _check_secrets(connector: TargetConnector, values: dict[str, str]) -> dict[str, str]:
    """Exactly the connector's secret fields, each within its length limits."""
    specs = {f.name: f for f in connector.secret_fields}
    unknown = sorted(set(values) - set(specs))
    if unknown:
        raise ApiError(
            422, "invalid_secrets", f"A {connector.label} target takes no secret named: {', '.join(unknown)}."
        )
    clean: dict[str, str] = {}
    for spec in connector.secret_fields:
        value = values.get(spec.name)
        if value is None or value == "":
            if spec.required:
                raise ApiError(422, "invalid_secrets", f"'{spec.label}' is required.")
            continue
        if not isinstance(value, str):
            raise ApiError(422, "invalid_secrets", f"'{spec.label}' must be text.")
        if (spec.min_length and len(value) < spec.min_length) or (spec.max_length and len(value) > spec.max_length):
            raise ApiError(
                422, "invalid_secrets",
                f"'{spec.label}' must be {spec.min_length or 1} to {spec.max_length or 'any'} characters.",
            )
        clean[spec.name] = value
    return clean
