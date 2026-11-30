"""Which connectors exist, and which connection methods are planned but not built.

Planned methods are listed so the dashboard can show them as unavailable with
the reason; they cannot be registered. Nothing here pretends a connector exists.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .base import TargetConnector
from .http import HttpConnector
from .shopcloud import ShopCloudConnector

CONNECTORS: dict[str, TargetConnector] = {c.kind: c for c in (ShopCloudConnector(), HttpConnector())}


@dataclass(frozen=True)
class ConnectionMethod:
    id: str
    label: str
    description: str
    available: bool
    kinds: tuple[str, ...] = ()
    planned_phase: str = ""


CONNECTION_METHODS: tuple[ConnectionMethod, ...] = (
    ConnectionMethod(
        "agent", "Application integration (agent/SDK)",
        "The application runs CloudAttackLab's integration: signed handshake, signed telemetry feed and "
        "target-side controls.", True, ("shopcloud",),
    ),
    ConnectionMethod(
        "http", "HTTP/HTTPS application or REST API",
        "Reachability only. No telemetry, scenarios or responses without an integration or log source.",
        True, ("http",),
    ),
    ConnectionMethod(
        "docker", "Docker-based application",
        "The bundled lab (ShopCloud and the test container) is Docker-based and is managed on the Lab page. "
        "Registering other Docker applications is not built yet.", False, (), "later",
    ),
    ConnectionMethod(
        "log_source", "Log-based integration (JSON, Docker, Loki)",
        "Collecting an application's logs without an integration API is not built yet.", False, (), "phase 4",
    ),
    ConnectionMethod(
        "aws", "AWS account", "AWS through STS role assumption and CloudTrail → EventBridge → SQS. Not built yet.",
        False, (), "phase 5",
    ),
    ConnectionMethod(
        "kubernetes", "Kubernetes cluster", "Kubernetes audit logs and RBAC scenarios. Not built yet.",
        False, (), "phase 7",
    ),
)


def get_connector(kind: str) -> TargetConnector | None:
    return CONNECTORS.get(kind)


def describe() -> dict:
    return {
        "connection_methods": [asdict(m) for m in CONNECTION_METHODS],
        "connectors": [c.form() for c in CONNECTORS.values()],
    }
