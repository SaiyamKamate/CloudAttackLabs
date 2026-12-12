"""Whose AWSDenyAll is it? The platform's own write ledger, checked against CloudTrail.

IAM has no conditional write: AttachRolePolicy succeeds whether or not the policy is
already attached, and returns nothing that says who attached it first. So neither a
successful call, nor a read before it, nor a timestamp proves that an attachment is the
platform's. Ownership is established only like this:

1. Every AttachRolePolicy / DetachRolePolicy of AWSDenyAll the platform makes goes through
   a `Ledger`: an audit row before the call (intent) and one after it, with the AWS
   RequestId of the answer (or of the error). Both rows are only flushed into the caller's
   transaction, which the caller commits after the call: a crash after the AWS call but
   before that commit loses BOTH rows, so the ledger is empty although AWS was changed.
   That case cannot be told apart from "no write" here; recovery.cleanup_decision closes it:
   a quarantine response with an execute attempt that may have reached AWS, and an empty
   ledger, is `ambiguous`, never `none`.
2. `assess()` looks up CloudTrail Event history (us-east-1, where IAM records) for every
   AttachRolePolicy and DetachRolePolicy of AWSDenyAll on the lab role, from the run's
   pre-flight (minus a margin) until now, and requires that
   - every successful one carries a request id the ledger recorded for this run (none by
     anyone else, before or after the platform's),
   - every request the ledger recorded as answered is in CloudTrail, and
   - no ledger write lacks a request id (unidentified: it cannot be matched),
   and only once `ownership_settle_seconds` have passed since the platform's last write
   (CloudTrail Event history can take about 15 minutes).
   Then the verdict is `owned`. Too early, or CloudTrail unreadable: `pending` (retry
   later). Anything else: `ambiguous` (a person decides). No platform write at all: `none`
   (any AWSDenyAll is someone else's).
3. `owned` is decided from what CloudTrail shows *now*. Event history can lag up to about
   15 minutes, so a write by someone else in that last stretch before the decision may not
   be visible yet. After the platform detaches AWSDenyAll on an `owned` verdict, the run
   therefore carries an ownership re-check (recovery.RECHECK_KEY), due one settle period
   after the detach: until it confirms `owned` over the whole window, new runs are refused;
   if it finds a foreign, missing or unidentified write, AWSDenyAll is put back and a person
   decides.

Only `owned` lets the platform detach AWSDenyAll; `pending` and `ambiguous` never do.

The window starts at the run's pre-flight minus WINDOW_MARGIN_SECONDS (IAM reads lag
writes). A previous run's own cleanup detach inside that margin (a second run started
within a minute) is therefore not in this run's ledger and makes the verdict `ambiguous`:
safe (nothing is detached), but a person must look.

Platform operations on the lab role are serialized by `role_lock` (one process).
"""
from __future__ import annotations

import json
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..models import AuditLog, ScenarioRun
from . import constants as c
from . import policies as p

AUDIT_ACTION = "aws.quarantine_write"
OWNED, PENDING, AMBIGUOUS, NONE = "owned", "pending", "ambiguous", "none"
WINDOW_MARGIN_SECONDS = 60          # before pre-flight: IAM reads lag writes by seconds
EVENT_NAMES = ("AttachRolePolicy", "DetachRolePolicy")
MAX_PAGES = 50


# --- serialization ----------------------------------------------------------------------
class RoleBusy(Exception):
    """Another platform operation is changing or checking the lab role."""


_locks: dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


def acquire_role(lab_id: Any, *, wait: float = 0) -> None:
    """One platform operation on the lab role at a time: a run's start and pre-flight, a
    response's execution, a rollback, a re-check and a cleanup. `wait` 0: refuse at once.
    Re-entrant in one thread (a manual cleanup holds it while its reset takes it again).
    In this process only: the backend runs one process (docs/aws-iam-lab.md 5c)."""
    with _locks_guard:
        lock = _locks.setdefault(str(lab_id), threading.RLock())
    if not (lock.acquire(timeout=wait) if wait > 0 else lock.acquire(blocking=False)):
        raise RoleBusy(f"another operation on the AWS IAM lab role is in progress (lab {lab_id}); retry shortly")


def release_role(lab_id: Any) -> None:
    _locks[str(lab_id)].release()


@contextmanager
def role_lock(lab_id: Any, *, wait: float = 0) -> Iterator[None]:
    acquire_role(lab_id, wait=wait)
    try:
        yield
    finally:
        release_role(lab_id)


# --- the ledger -----------------------------------------------------------------------------
def request_id_of(value: Any) -> Optional[str]:
    """The AWS RequestId of a botocore answer or ClientError, if it has one."""
    response = value if isinstance(value, dict) else getattr(value, "response", None)
    if not isinstance(response, dict):
        return None
    rid = (response.get("ResponseMetadata") or {}).get("RequestId")
    return str(rid) if rid else None


def _error_code(exc: BaseException) -> Optional[str]:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return (response.get("Error") or {}).get("Code")
    return getattr(exc, "code", None)


class Ledger:
    """Records the platform's AWSDenyAll writes for one run, in the caller's session (the
    caller commits). Losing a record can only make ownership `ambiguous`, never `owned`."""

    def __init__(self, session: Session, run_id: Any, *, actor: str, by: str) -> None:
        self.session, self.run_id, self.actor, self.by = session, str(run_id), actor, by

    def write(self, op: str, principal: str, call: Callable[[], Any]) -> Any:
        write_id = str(uuid.uuid4())
        base = {"write_id": write_id, "op": op, "policy": c.QUARANTINE_POLICY_NAME,
                "role": f"{c.ROLE_PATH}{c.ROLE_NAME}", "principal": principal, "by": self.by}
        self._record({**base, "phase": "intent"})
        try:
            result = call()
        except Exception as exc:
            self._record({**base, "phase": "done", "outcome": "error", "request_id": request_id_of(exc),
                          "error_code": _error_code(exc) or type(exc).__name__})
            raise
        self._record({**base, "phase": "done", "outcome": "ok", "request_id": request_id_of(result)})
        return result

    def _record(self, detail: dict[str, Any]) -> None:
        audit.record(self.session, actor=self.actor, action=AUDIT_ACTION, object_type="scenario_run",
                     object_id=self.run_id, detail=detail)
        self.session.flush()


def platform_writes(session: Session, run_id: Any) -> dict[str, Any]:
    """The ledger of a run: request ids, writes that cannot be matched, the last write's time."""
    rows = list(session.scalars(select(AuditLog).where(
        AuditLog.action == AUDIT_ACTION, AuditLog.object_type == "scenario_run",
        AuditLog.object_id == str(run_id)).order_by(AuditLog.id)))
    intents: dict[str, dict] = {}
    done: dict[str, dict] = {}
    last: Optional[datetime] = None
    for row in rows:
        detail = row.detail or {}
        (done if detail.get("phase") == "done" else intents)[detail.get("write_id")] = detail
        last = max(filter(None, (last, _aware(row.timestamp))), default=None)
    ids, answered, unidentified = set(), set(), []
    for write_id, intent in intents.items():
        outcome = done.get(write_id)
        rid = (outcome or {}).get("request_id")
        if not rid:
            unidentified.append({"op": intent.get("op"), "by": intent.get("by"),
                                 "why": "no answer recorded" if outcome is None else "no request id in the answer"})
            continue
        ids.add(rid)
        if outcome.get("outcome") == "ok":
            answered.add(rid)
    return {"count": len(intents), "ids": ids, "answered": answered, "unidentified": unidentified, "last": last}


# --- CloudTrail -------------------------------------------------------------------------------
def lookup_quarantine_events(cloudtrail, start: datetime, end: datetime) -> list[dict[str, Any]]:
    """Every AttachRolePolicy / DetachRolePolicy of AWSDenyAll on the lab role in [start, end],
    from us-east-1 Event history: request id, event name, error code, time, principal name."""
    region = getattr(getattr(cloudtrail, "meta", None), "region_name", None)
    if region != c.IAM_CLOUDTRAIL_REGION:
        raise ValueError(f"the CloudTrail client is for '{region}'; IAM events are in {c.IAM_CLOUDTRAIL_REGION}")
    found: dict[str, dict[str, Any]] = {}
    for name in EVENT_NAMES:
        token = None
        for _ in range(MAX_PAGES):
            kwargs: dict[str, Any] = {"StartTime": start, "EndTime": end,
                                      "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}]}
            if token:
                kwargs["NextToken"] = token
            page = cloudtrail.lookup_events(**kwargs)
            for item in page.get("Events", []):
                try:
                    record = json.loads(item.get("CloudTrailEvent") or "{}")
                except ValueError:
                    continue
                params = record.get("requestParameters") or {}
                if (record.get("eventSource") != "iam.amazonaws.com" or record.get("eventName") != name
                        or params.get("roleName") != c.ROLE_NAME or params.get("policyArn") != p.QUARANTINE_ARN):
                    continue
                issuer = (((record.get("userIdentity") or {}).get("sessionContext") or {})
                          .get("sessionIssuer") or {}).get("userName")
                key = record.get("eventID") or str(uuid.uuid4())
                found[key] = {"request_id": record.get("requestID"), "event": name,
                              "error": record.get("errorCode"), "at": record.get("eventTime"),
                              "principal": issuer or (record.get("userIdentity") or {}).get("type")}
            token = page.get("NextToken")
            if not token:
                break
        else:
            raise ValueError("too many CloudTrail pages")
    return sorted(found.values(), key=lambda e: e["at"] or "")


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def window_start(run: ScenarioRun) -> datetime:
    """From the run's pre-flight (which saw no AWSDenyAll), minus a margin."""
    checked = (run.parameters or {}).get("checked_at")
    start = None
    if isinstance(checked, str):
        try:
            start = _aware(datetime.fromisoformat(checked))
        except ValueError:
            start = None
    start = start or _aware(run.started_at) or datetime.now(timezone.utc) - timedelta(days=1)
    return start - timedelta(seconds=WINDOW_MARGIN_SECONDS)


def assess(session: Session, run: ScenarioRun, cloudtrail_client: Callable[[], Any], *, now: datetime,
           settle_seconds: float) -> dict[str, Any]:
    """The ownership verdict for any AWSDenyAll on the lab role now (see the module doc).
    Holds request ids, event names and principal role names only: no account, no ARN."""
    ledger = platform_writes(session, run.id)
    result: dict[str, Any] = {"verdict": NONE, "platform_writes": ledger["count"], "foreign": [],
                              "missing": [], "unidentified": ledger["unidentified"], "checked_at": now.isoformat()}
    if not ledger["count"]:
        result["reason"] = "the platform never attached or detached AWSDenyAll for this run"
        return result
    ready = (ledger["last"] or now) + timedelta(seconds=settle_seconds)
    if now < ready:
        return {**result, "verdict": PENDING, "retry_after": ready.isoformat(),
                "reason": f"CloudTrail is not yet trusted to be complete (wait until {ready:%H:%M} UTC)"}
    try:
        events = lookup_quarantine_events(cloudtrail_client(), window_start(run), now)
    except Exception as exc:
        return {**result, "verdict": PENDING,
                "reason": f"CloudTrail could not be read ({_error_code(exc) or type(exc).__name__})"}
    seen = {e["request_id"] for e in events}
    foreign = [{"event": e["event"], "at": e["at"], "principal": e["principal"]}
               for e in events if not e["error"] and e["request_id"] not in ledger["ids"]]
    missing = sorted(ledger["answered"] - seen)
    result.update(foreign=foreign, missing=missing, events=len(events))
    if foreign:
        return {**result, "verdict": AMBIGUOUS,
                "reason": f"{len(foreign)} attach or detach of AWSDenyAll by someone other than the platform"}
    if ledger["unidentified"]:
        return {**result, "verdict": AMBIGUOUS,
                "reason": "a platform write of AWSDenyAll has no AWS request id, so it cannot be matched in CloudTrail"}
    if missing:
        return {**result, "verdict": AMBIGUOUS,
                "reason": f"{len(missing)} platform write(s) of AWSDenyAll are not in CloudTrail"}
    return {**result, "verdict": OWNED, "reason": "every attach and detach of AWSDenyAll since pre-flight is the "
                                                  "platform's own, by request id"}
