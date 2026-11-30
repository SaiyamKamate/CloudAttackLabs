"""What CloudAttackLab may do with a target, decided from verified facts only.

    connection           the connection check passed (status `verified`)
    telemetry            a fresh test record came back through the target's telemetry path
    scenario:<id>        the scenario may run: connection and telemetry verified, the
                         connector sends scenario traffic, and the target offers every
                         feature the scenario `requires`
    response:<action>    the connector can carry out the action and the target offers
                         the feature it needs

Every entry is `supported`, `unverified` (possible, not proven yet) or
`unsupported`, with the reason. This is a pure function of the target row, its
connector and the scenario catalogue, so it is always current; it is also
stored in `target_capabilities` after each verification, with evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional

from ..models import CapabilityStatus, Target, TargetStatus
from ..schemas.scenario import ScenarioDefinition
from .base import TargetConnector

SUPPORTED = CapabilityStatus.supported.value
UNSUPPORTED = CapabilityStatus.unsupported.value
UNVERIFIED = CapabilityStatus.unverified.value


@dataclass(frozen=True)
class CapabilityCheck:
    capability: str
    status: str
    reason: str
    evidence: Optional[dict[str, Any]] = None

    @property
    def supported(self) -> bool:
        return self.status == SUPPORTED


def evaluate(
    target: Target, connector: Optional[TargetConnector], scenarios: Iterable[ScenarioDefinition]
) -> list[CapabilityCheck]:
    if connector is None:
        return [CapabilityCheck("connection", UNSUPPORTED, f"no connector for target kind '{target.kind}'")]

    features = set(target.capabilities or [])
    checks: list[CapabilityCheck] = []

    # connection
    if target.status == TargetStatus.verified.value:
        connected = CapabilityCheck("connection", SUPPORTED, "the connection check passed",
                                    {"verified_at": _iso(target.verified_at)})
    elif target.status == TargetStatus.disabled.value:
        connected = CapabilityCheck("connection", UNSUPPORTED, "the target is disabled")
    else:
        connected = CapabilityCheck("connection", UNVERIFIED, "run Verify connection")
    checks.append(connected)

    # telemetry
    if not connector.telemetry_sources():
        telemetry = CapabilityCheck("telemetry", UNSUPPORTED, connector.telemetry_unsupported_reason())
    elif target.telemetry_verified_at is not None and connected.supported:
        telemetry = CapabilityCheck("telemetry", SUPPORTED, "a test record came back through the telemetry feed",
                                    {"verified_at": _iso(target.telemetry_verified_at)})
    else:
        telemetry = CapabilityCheck("telemetry", UNVERIFIED, "verify the connection, then run Verify telemetry")
    checks.append(telemetry)

    # scenarios of this target kind (and, for a connector that runs none, the reason)
    for scenario in sorted(scenarios, key=lambda s: s.id):
        if scenario.type != "application":
            continue
        name = f"scenario:{scenario.id}"
        if not connector.runs_scenarios:
            if scenario.target == "shopcloud" or scenario.target == target.kind:
                checks.append(CapabilityCheck(
                    name, UNSUPPORTED,
                    f"a {connector.label} connection cannot run scenarios: there is no target-side support "
                    "to confirm and control the experiment",
                ))
            continue
        if scenario.target != target.kind:
            continue
        missing = sorted(set(_names(scenario.requires)) - features) if connected.supported else []
        if missing:
            checks.append(CapabilityCheck(name, UNSUPPORTED, f"the target does not offer: {', '.join(missing)}"))
        elif not connected.supported:
            checks.append(CapabilityCheck(name, UNVERIFIED, "verify the connection first"))
        elif not telemetry.supported:
            checks.append(CapabilityCheck(name, UNVERIFIED, "verify the telemetry first: without it nothing is detected"))
        else:
            checks.append(CapabilityCheck(name, SUPPORTED, "connection, telemetry and every required feature verified",
                                          {"requires": sorted(_names(scenario.requires))}))

    # response actions named by scenarios that could target this kind
    actions = sorted({s.response.action for s in scenarios if s.response is not None and s.type == "application"})
    for action in actions:
        name = f"response:{action}"
        feature = connector.response_actions.get(action)
        if feature is None:
            checks.append(CapabilityCheck(name, UNSUPPORTED, f"a {connector.label} connection cannot carry out {action}"))
        elif not connected.supported:
            checks.append(CapabilityCheck(name, UNVERIFIED, "verify the connection first"))
        elif feature not in features:
            checks.append(CapabilityCheck(name, UNSUPPORTED, f"the target does not offer {feature}"))
        else:
            checks.append(CapabilityCheck(name, SUPPORTED, f"the target offers {feature}"))
    return checks


def find(checks: list[CapabilityCheck], capability: str) -> Optional[CapabilityCheck]:
    return next((c for c in checks if c.capability == capability), None)


def _names(values) -> list[str]:
    return [getattr(v, "value", v) for v in values]


def _iso(value) -> Optional[str]:
    return value.isoformat() if value is not None else None
