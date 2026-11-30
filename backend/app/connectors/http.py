"""A plain HTTP/HTTPS application or REST API, with no integration on the application side.

What it can do, honestly: check that the application answers on a health path.
That is all. It gives CloudAttackLab no logs, so nothing can be detected, and
there is no target-side control, so no scenario may run and no response can be
taken. Those need an integration (an agent or SDK such as ShopCloud's) or a log
source; the capability list says so for each one.
"""
from __future__ import annotations

import re
from typing import Any

from ..lab_manager.target import TargetHealth
from ..models import Target
from .base import CheckContext, ConnectorError, FieldSpec, Identity, TargetConnector

# A path only: no scheme, host, query, fragment, '..' or encoded characters.
HEALTH_PATH = re.compile(r"^/[A-Za-z0-9._~/-]{0,199}$")


class HttpConnector(TargetConnector):
    kind = "http"
    label = "HTTP/HTTPS application"
    connection_method = "http"
    description = (
        "Any web application or REST API, reached over HTTP or HTTPS. CloudAttackLab can only check that it "
        "answers. Without an integration or log source it cannot collect its telemetry, run scenarios "
        "against it or take response actions."
    )
    config_fields = (
        FieldSpec("health_path", "Health check path", "text", required=False, default="/health",
                  help="A path on the application that answers 2xx when it is up, e.g. /health.",
                  max_length=200, pattern=HEALTH_PATH.pattern),
    )

    def check_field(self, spec: FieldSpec, value: Any) -> Any:
        if spec.name == "health_path":
            if not isinstance(value, str) or not HEALTH_PATH.match(value) or ".." in value:
                raise ConnectorError("the health check path must be a plain path such as /health")
        return value

    def _path(self, target: Target) -> str:
        return (target.config or {}).get("health_path") or "/health"

    def health(self, target: Target, ctx: CheckContext) -> TargetHealth:
        return ctx.client.probe(self._path(target))

    def verify_connection(self, target: Target, ctx: CheckContext) -> Identity:
        result = ctx.client.probe(self._path(target))
        if not result.healthy:
            raise ConnectorError(
                f"GET {self._path(target)} did not answer 2xx: {result.error or f'HTTP {result.status_code}'}"
            )
        return Identity(features=(), evidence={"health_path": self._path(target), "status_code": result.status_code})

    def telemetry_unsupported_reason(self) -> str:
        return (
            "a basic HTTP connection gives CloudAttackLab no access to the application's logs; "
            "it needs an integration (agent/SDK) or a log source"
        )
