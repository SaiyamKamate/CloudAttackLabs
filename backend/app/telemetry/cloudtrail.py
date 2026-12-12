"""CloudTrail telemetry for the AWS IAM lab: a source and its normalizer.

`CloudTrailSource` reads CloudTrail **Event history** through `LookupEvents` (free,
90 days, management events; IAM is global, so its events are in us-east-1). It is
given a CloudTrail client (boto3 shape); it never creates one or reads credentials,
so importing or testing it never reaches AWS. Event history arrives late (typically
within 5 to 15 minutes), so the source is `late_arriving` and the run keeps polling
until the count settles or its own timeout passes.

What is kept: the source returns **minimized** records, one JSON line each, so the
stored `raw` holds no ARN, account id, IP address, user agent, access key, session
name or policy document; only:
  event_id, event_time, event_name, event_source, aws_region, read_only,
  principal_type, principal (a short name), target_kind, target_name, policy_name,
  error_code.

What is kept out:
- events of any other account than the authorized one;
- read-only events, and events about anything but the lab (`cal-d4-lab` and its
  `/cal-d4/` managed policies) — other activity in the account is never stored;
- CloudAttackLab's own responder and monitor roles (the response's AWSDenyAll attach
  must not raise an incident of its own): only as assumed roles. IAM users and roles have
  separate names, so an IAM user called `cal-d4-responder` is never mistaken for the role.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from ..cloud_lab import constants as c
from ..schemas.event import EventSource, EventType, NormalizedEvent, Outcome, Severity
from .normalize import RunContext
from .source import TelemetrySourceError

IAM_EVENT_SOURCE = "iam.amazonaws.com"
CLOUDTRAIL_REGION = c.IAM_CLOUDTRAIL_REGION   # IAM is global: its events are in us-east-1, whatever the lab region

# The IAM calls that change what a principal may do (ATT&CK T1098, Account Manipulation).
# Deletes and detaches only take permissions away and are not detected.
POLICY_CHANGE_EVENTS = {
    "PutRolePolicy": ("role", "put inline policy {policy} on role {target}"),
    "AttachRolePolicy": ("role", "attached policy {policy} to role {target}"),
    "PutUserPolicy": ("user", "put inline policy {policy} on user {target}"),
    "AttachUserPolicy": ("user", "attached policy {policy} to user {target}"),
    "PutGroupPolicy": ("group", "put inline policy {policy} on group {target}"),
    "AttachGroupPolicy": ("group", "attached policy {policy} to group {target}"),
    "CreatePolicyVersion": ("policy", "created a new version of policy {target}"),
    "SetDefaultPolicyVersion": ("policy", "changed the default version of policy {target}"),
    "UpdateAssumeRolePolicy": ("role", "changed the trust policy of role {target}"),
}

# CloudAttackLab's own principals whose changes are bookkeeping, not attacks: these role
# names, and only when CloudTrail reports an assumed-role session of them.
PLATFORM_PRINCIPALS = frozenset({"cal-d4-responder", "cal-d4-monitor"})
PLATFORM_PRINCIPAL_TYPE = "AssumedRole"
LAB_MANAGED_POLICIES = frozenset({c.BASELINE_POLICY_NAME, c.BOUNDARY_POLICY_NAME})

MAX_RESULTS = 50          # LookupEvents' page limit
MAX_PAGES = 20            # 1,000 events: far more than a lab run makes; more is refused, not truncated
PAGE_INTERVAL_SECONDS = 0.5   # LookupEvents allows 2 requests per second per account and region
THROTTLE_RETRIES = 3


def _error_code(exc: Exception) -> Optional[str]:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return (response.get("Error") or {}).get("Code")
    return None


def _last(value: Any) -> Optional[str]:
    """`arn:aws:iam::...:policy/cal-d4/cal-d4-baseline` -> `cal-d4-baseline`; a plain name stays."""
    if not isinstance(value, str) or not value:
        return None
    return value.rsplit("/", 1)[-1].rsplit(":", 1)[-1] or None


def _path_of(arn: Any) -> Optional[str]:
    """`arn:aws:iam::...:policy/cal-d4/name` -> `/cal-d4/`."""
    if not isinstance(arn, str) or ":policy/" not in arn:
        return None
    rest = arn.split(":policy/", 1)[1]
    return "/" + rest.rsplit("/", 1)[0] + "/" if "/" in rest else "/"


def _principal(identity: dict[str, Any]) -> tuple[str, str]:
    """(type, short name). Never an ARN, account id, access key or session name."""
    kind = str(identity.get("type") or "Unknown")
    if kind == "AssumedRole":
        issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
        name = issuer.get("userName") or _last(issuer.get("arn"))
    elif kind == "IAMUser":
        name = identity.get("userName")
    elif kind == "Root":
        name = "root"
    else:
        name = identity.get("invokedBy") or kind
    return kind, str(name or "unknown")[:120]


def minimize(detail: dict[str, Any], account_id: str) -> Optional[dict[str, Any]]:
    """The kept subset of one CloudTrail event, or None if the event is not the lab's."""
    if detail.get("eventSource") != IAM_EVENT_SOURCE or detail.get("readOnly") is True:
        return None
    if str(detail.get("recipientAccountId") or "") != account_id:
        return None
    name = detail.get("eventName")
    if name not in POLICY_CHANGE_EVENTS:
        return None
    kind, _ = POLICY_CHANGE_EVENTS[name]
    params = detail.get("requestParameters") or {}
    if kind == "role":
        target = params.get("roleName")
        policy = params.get("policyName") or _last(params.get("policyArn"))
        in_lab = target == c.ROLE_NAME
    elif kind == "policy":
        target = _last(params.get("policyArn"))
        policy = target
        in_lab = target in LAB_MANAGED_POLICIES and _path_of(params.get("policyArn")) == c.ROLE_PATH
    else:
        # The lab has no IAM users or groups: their changes are never the lab's.
        return None
    if not in_lab:
        return None
    principal_type, principal = _principal(detail.get("userIdentity") or {})
    return {
        "event_id": str(detail.get("eventID") or ""),
        "event_time": detail.get("eventTime"),
        "event_name": name,
        "event_source": IAM_EVENT_SOURCE,
        "aws_region": detail.get("awsRegion"),
        "read_only": False,
        "principal_type": principal_type,
        "principal": principal,
        "target_kind": kind,
        "target_name": target,
        "policy_name": policy,
        "error_code": detail.get("errorCode"),
    }


class CloudTrailSource:
    """Minimized IAM policy-change events about the lab, from CloudTrail Event history."""

    name = "cloudtrail"
    late_arriving = True

    def __init__(
        self, client, account_id: str, *, sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.client = client
        self.account_id = account_id
        self.sleep = sleep
        self.clock = clock

    def _require_lookup_region(self) -> None:
        """LookupEvents only sees the region its client calls. IAM's events are in us-east-1,
        so a client for the lab region (or any other) would find nothing: refuse it."""
        region = getattr(getattr(self.client, "meta", None), "region_name", None)
        if region != CLOUDTRAIL_REGION:
            raise TelemetrySourceError(
                f"The CloudTrail client is for '{region}'; IAM events are looked up in {CLOUDTRAIL_REGION}."
            )

    def _lookup(self, **kwargs) -> dict[str, Any]:
        for attempt in range(THROTTLE_RETRIES + 1):
            try:
                return self.client.lookup_events(**kwargs)
            except Exception as exc:
                code = _error_code(exc)
                if code in ("ThrottlingException", "Throttling") and attempt < THROTTLE_RETRIES:
                    self.sleep(PAGE_INTERVAL_SECONDS * 2 ** (attempt + 1))
                    continue
                raise TelemetrySourceError(
                    f"CloudTrail LookupEvents failed ({code or type(exc).__name__})."
                ) from None  # the AWS message can hold ARNs and account ids; never shown
        raise AssertionError("unreachable")

    def collect(self, since: Optional[datetime] = None) -> list[str]:
        self._require_lookup_region()
        start = since or (self.clock() - timedelta(minutes=15))
        kwargs: dict[str, Any] = {
            "LookupAttributes": [{"AttributeKey": "EventSource", "AttributeValue": IAM_EVENT_SOURCE}],
            "StartTime": start,
            "EndTime": self.clock(),
            "MaxResults": MAX_RESULTS,
        }
        records: list[dict[str, Any]] = []
        for page in range(MAX_PAGES):
            if page:
                self.sleep(PAGE_INTERVAL_SECONDS)
            response = self._lookup(**kwargs)
            for item in response.get("Events", []):
                try:
                    detail = json.loads(item.get("CloudTrailEvent") or "")
                except ValueError:
                    continue
                if isinstance(detail, dict):
                    kept = minimize(detail, self.account_id)
                    if kept is not None and kept["event_id"]:
                        records.append(kept)
            token = response.get("NextToken")
            if not token:
                break
            kwargs["NextToken"] = token
        else:
            raise TelemetrySourceError(
                f"CloudTrail returned more than {MAX_PAGES * MAX_RESULTS} IAM events for the run's window; "
                "refusing to drop any. Narrow the window or check the account's activity."
            )
        records.sort(key=lambda r: (str(r["event_time"]), r["event_id"]))  # oldest first
        return [json.dumps(r, sort_keys=True) for r in records]

    def check(self) -> None:
        self._require_lookup_region()
        self._lookup(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": IAM_EVENT_SOURCE}],
            StartTime=self.clock() - timedelta(minutes=1), EndTime=self.clock(), MaxResults=1,
        )


def _outcome(error_code: Any) -> Outcome:
    if not error_code:
        return Outcome.success
    code = str(error_code)
    if "AccessDenied" in code or code in ("UnauthorizedOperation", "Client.UnauthorizedOperation"):
        return Outcome.denied
    return Outcome.failure


def _timestamp(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def normalize_cloudtrail(record: dict[str, Any], ctx: RunContext, origin: str = "cloudtrail") -> Optional[NormalizedEvent]:
    """One minimized CloudTrail record -> an `iam_policy_changed` event, or None."""
    name = record.get("event_name")
    if record.get("event_source") != IAM_EVENT_SOURCE or name not in POLICY_CHANGE_EVENTS:
        return None
    principal = record.get("principal")
    if not isinstance(principal, str) or not principal:
        return None
    if principal in PLATFORM_PRINCIPALS and record.get("principal_type") == PLATFORM_PRINCIPAL_TYPE:
        return None
    timestamp = _timestamp(record.get("event_time"))
    event_id = record.get("event_id")
    target = record.get("target_name")
    if timestamp is None or not isinstance(event_id, str) or not event_id or not isinstance(target, str):
        return None
    kind, template = POLICY_CHANGE_EVENTS[name]
    if (kind == "role" and target != c.ROLE_NAME) or (kind == "policy" and target not in LAB_MANAGED_POLICIES) \
            or kind in ("user", "group"):
        return None  # only the lab's own role and policies, even if a record got this far
    outcome = _outcome(record.get("error_code"))
    resource = f"iam-role:{c.ROLE_NAME}" if kind == "role" else f"iam-policy:{target}"
    message = f"{principal} " + template.format(policy=record.get("policy_name") or "?", target=target)
    if outcome != Outcome.success:
        message += f" ({outcome.value}: {record.get('error_code')})"
    return NormalizedEvent(
        timestamp=timestamp,
        source=EventSource.cloud,
        event_type=EventType.iam_policy_changed,
        severity=Severity.medium if outcome == Outcome.success else Severity.low,
        resource=resource,
        message=message,
        raw_event_reference=f"{origin}:iam:{event_id}",
        scenario_id=ctx.scenario_id,
        lab_id=ctx.lab_id,
        run_id=ctx.run_id,
        username=principal,
        actor=principal,
        action=f"iam:{name}",
        outcome=outcome,
        provider="aws",
        region=record.get("aws_region") if isinstance(record.get("aws_region"), str) else None,
        correlation_key=f"run:{ctx.run_id}|actor:{principal}",
    )
