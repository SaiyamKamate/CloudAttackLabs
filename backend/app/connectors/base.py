"""The Target Connector interface: one way of connecting CloudAttackLab to a target.

A connector says what a target registration needs (fields, secrets), how to
verify the connection and the telemetry, how to check health, and which
*features* a verified target has. What CloudAttackLab may then do with it
(collect telemetry, run a scenario, take a response action) is decided in one
place, `capabilities.py`, from those verified facts. Nothing is assumed from
the connection alone: a basic HTTP target that answers its health check has
the `connection` capability and nothing else.

Every connector goes through the same URL policy (targets/url_policy.py) and the
same pinned, redirect-free, size-capped HTTP client, and feeds the same event
model, detection, incidents, risk and response engines.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..lab_manager.target import TargetHealth
from ..models import Target
from ..targets.integration_client import IntegrationClient


class ConnectorError(Exception):
    """A connection, handshake or telemetry check failed. The message is safe to show."""


class NotSupported(ConnectorError):
    """This connector cannot do that at all (not a failure of the target)."""


@dataclass(frozen=True)
class FieldSpec:
    """One field of the registration form for a connector (drives the dashboard form)."""

    name: str
    label: str
    kind: str = "text"            # text | url | secret | select | number
    required: bool = True
    help: str = ""
    default: Any = None
    options: tuple[str, ...] = ()
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    pattern: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "label": self.label, "kind": self.kind, "required": self.required,
            "help": self.help, "default": self.default, "options": list(self.options),
            "min_length": self.min_length, "max_length": self.max_length, "pattern": self.pattern,
        }


@dataclass(frozen=True)
class Identity:
    """What a successful connection check proved about the target."""

    features: tuple[str, ...] = ()           # e.g. ("login_endpoint", "rate_limit_control", ...)
    instance_id: Optional[str] = None
    app_version: Optional[str] = None
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TelemetrySourceSpec:
    kind: str
    description: str


@dataclass(frozen=True)
class CheckContext:
    """Things a check may need besides the target: time, waiting, and the HTTP client."""

    client: IntegrationClient
    sleep: Callable[[float], None]
    clock: Callable[[], float]


class TargetConnector(ABC):
    kind: str = ""                 # the target kind it handles, e.g. "shopcloud", "http"
    label: str = ""
    connection_method: str = ""    # see registry.CONNECTION_METHODS
    description: str = ""
    config_fields: tuple[FieldSpec, ...] = ()
    secret_fields: tuple[FieldSpec, ...] = ()
    # Response actions it can carry out, and the target feature each one needs.
    response_actions: dict[str, str] = {}
    # True if scenario traffic may be sent to targets of this kind (with authorization).
    runs_scenarios: bool = False

    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        """The connector's non-secret settings, checked. Unknown keys are refused."""
        allowed = {f.name: f for f in self.config_fields}
        unknown = sorted(set(config) - set(allowed))
        if unknown:
            raise ConnectorError(f"unknown setting(s) for a {self.kind} target: {', '.join(unknown)}")
        clean: dict[str, Any] = {}
        for spec in self.config_fields:
            value = config.get(spec.name, spec.default)
            if value is None and spec.required:
                raise ConnectorError(f"'{spec.label}' is required")
            if value is not None:
                clean[spec.name] = self.check_field(spec, value)
        return clean

    def check_field(self, spec: FieldSpec, value: Any) -> Any:
        return value

    def form(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "connection_method": self.connection_method,
            "description": self.description,
            "config_fields": [f.as_dict() for f in self.config_fields],
            "secret_fields": [f.as_dict() for f in self.secret_fields],
            "runs_scenarios": self.runs_scenarios,
            "response_actions": sorted(self.response_actions),
            "telemetry_sources": [s.__dict__ for s in self.telemetry_sources()],
        }

    @abstractmethod
    def health(self, target: Target, ctx: CheckContext) -> TargetHealth:
        """Is the target up? Sends at most one unauthenticated request."""

    @abstractmethod
    def verify_connection(self, target: Target, ctx: CheckContext) -> Identity:
        """Prove reachability and authentication; raise ConnectorError otherwise."""

    def verify_telemetry(self, target: Target, ctx: CheckContext) -> dict[str, Any]:
        """Prove that a fresh record reaches CloudAttackLab; return evidence. Raise ConnectorError."""
        raise NotSupported(self.telemetry_unsupported_reason())

    def telemetry_sources(self) -> list[TelemetrySourceSpec]:
        return []

    def telemetry_unsupported_reason(self) -> str:
        return f"a {self.label} connection does not give CloudAttackLab any telemetry"
