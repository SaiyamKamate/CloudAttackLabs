"""ShopCloud through its integration API (/integration/v1): an application-side integration.

This is the existing, working integration moved behind the connector interface,
unchanged in behaviour:

- connection: GET /health, then the HMAC-signed handshake whose proof shows the
  application holds the integration key; the answer's own signature is checked;
- telemetry: ask for one test event, then read it back from the signed event feed;
- features: what the handshake says the application offers.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from ..lab_manager.target import TargetHealth
from ..models import Target
from ..targets.integration_client import IntegrationError, handshake_proof
from .base import CheckContext, ConnectorError, FieldSpec, Identity, TargetConnector, TelemetrySourceSpec

TELEMETRY_SCHEMA = "shopcloud.security_event/1"
# The handshake must list these, or the target is not a usable ShopCloud.
REQUIRED_FEATURES = ("login_endpoint", "rate_limit_control", "telemetry_feed_v1")
TELEMETRY_CHECK_SECONDS = 10.0


class ShopCloudConnector(TargetConnector):
    kind = "shopcloud"
    label = "ShopCloud (integration API)"
    connection_method = "agent"
    description = (
        "A ShopCloud instance with its CloudAttackLab integration switched on (INTEGRATION_KEY). "
        "Signed handshake, signed security-event feed, scenarios with explicit authorization, "
        "and the temporary rate limit response."
    )
    secret_fields = (
        FieldSpec("integration_key", "Integration key", "secret", help="ShopCloud's INTEGRATION_KEY. Never shown again.",
                  min_length=32, max_length=256),
        FieldSpec("control_token", "Lab control token", "secret",
                  help="ShopCloud's LAB_CONTROL_TOKEN (X-Lab-Token), for reset and the rate limit. Never shown again.",
                  min_length=8, max_length=256),
    )
    response_actions = {"temporary_rate_limit": "rate_limit_control", "suspend_test_account": "account_control"}
    runs_scenarios = True

    def telemetry_sources(self) -> list[TelemetrySourceSpec]:
        return [TelemetrySourceSpec("shopcloud_feed", "ShopCloud security events through the signed /integration/v1/events feed")]

    def health(self, target: Target, ctx: CheckContext) -> TargetHealth:
        return ctx.client.health()

    def verify_connection(self, target: Target, ctx: CheckContext) -> Identity:
        try:
            health = ctx.client.health()
            if not health.healthy:
                raise ConnectorError(
                    f"GET /health did not answer 200 {{\"status\": \"ok\"}}: "
                    f"{health.error or f'HTTP {health.status_code}'}"
                )
            challenge = secrets.token_hex(32)
            answer = ctx.client.handshake(challenge, str(target.id))
        except IntegrationError as exc:
            raise ConnectorError(str(exc)) from None
        return check_handshake(answer, target, challenge)

    def verify_telemetry(self, target: Target, ctx: CheckContext) -> dict[str, Any]:
        nonce = secrets.token_hex(16)
        since = (datetime.now(timezone.utc) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            ctx.client.telemetry_test(nonce)
            event = self._wait_for_test_event(ctx, target, nonce, since)
        except IntegrationError as exc:
            raise ConnectorError(str(exc)) from None
        return {
            "test_event_seq": event.get("seq"), "request_id": event.get("request_id"),
            "schema": event.get("schema"), "instance_id": event.get("instance_id"),
        }

    def _wait_for_test_event(self, ctx: CheckContext, target: Target, nonce: str, since: str) -> dict:
        deadline = ctx.clock() + TELEMETRY_CHECK_SECONDS
        while True:
            after_seq = 0
            for _ in range(20):  # at most 20 pages per look
                page = ctx.client.events(since=since, after_seq=after_seq, limit=1000)
                events = page.get("events")
                if not isinstance(events, list):
                    raise ConnectorError("the event feed did not return a list of events")
                for event in events:
                    if isinstance(event, dict) and event.get("test_nonce") == nonce:
                        check_record(event, target)
                        return event
                next_seq = page.get("next_seq")
                if not events or not isinstance(next_seq, int) or next_seq <= after_seq:
                    break
                after_seq = next_seq
            if ctx.clock() >= deadline:
                raise ConnectorError(
                    f"the test event did not appear in the event feed within {TELEMETRY_CHECK_SECONDS:g} s"
                )
            ctx.sleep(1)


def check_handshake(answer: dict, target: Target, challenge: str) -> Identity:
    """The identity in a handshake answer, after checking it is ShopCloud and holds the key."""
    instance_id = answer.get("instance_id")
    if not isinstance(instance_id, str) or not 1 <= len(instance_id) <= 64:
        raise ConnectorError("the handshake has no valid instance_id")
    expected = handshake_proof(target.integration_key or "", challenge, str(target.id), instance_id)
    proof = answer.get("proof")
    if not isinstance(proof, str) or not secrets.compare_digest(proof, expected):
        raise ConnectorError("the handshake proof is wrong: the application does not hold this integration key")
    if answer.get("kind") != target.kind or answer.get("app") != target.kind:
        raise ConnectorError(f"the application says it is '{answer.get('kind')}', not '{target.kind}'")
    if answer.get("telemetry_schema") != TELEMETRY_SCHEMA:
        raise ConnectorError(f"unsupported telemetry schema '{answer.get('telemetry_schema')}'")
    capabilities = answer.get("capabilities")
    if not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities):
        raise ConnectorError("the handshake has no capability list")
    missing = [c for c in REQUIRED_FEATURES if c not in capabilities]
    if missing:
        raise ConnectorError(f"the application lacks required capabilities: {', '.join(missing)}")
    app_version = answer.get("app_version")
    interface_version = answer.get("interface_version")
    return Identity(
        features=tuple(c[:64] for c in capabilities[:20]),
        instance_id=instance_id,
        app_version=app_version[:32] if isinstance(app_version, str) else None,
        evidence={"interface_version": interface_version if isinstance(interface_version, str) else None},
    )


def check_record(event: dict, target: Target) -> None:
    if event.get("schema") != TELEMETRY_SCHEMA:
        raise ConnectorError(f"the test event has schema '{event.get('schema')}', not '{TELEMETRY_SCHEMA}'")
    if event.get("instance_id") != target.instance_id:
        raise ConnectorError("the test event comes from another instance than the one verified")
    for name in ("timestamp", "event", "request_id"):
        if not isinstance(event.get(name), str) or not event.get(name):
            raise ConnectorError(f"the test event has no '{name}'")
