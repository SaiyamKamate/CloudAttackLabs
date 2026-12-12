"""Mark response actions as reverted once the target is back at its baseline.

Kept separate from the service so the Lab Manager (lab reset) and the Scenario
Engine (cleanup) can call it without importing the rest of the Response Manager.
This updates rows; the caller has already turned the limit off (or recreated the
container) on the target, and the caller commits.

Since Phase 3 a revert is also checked when the caller can check it (`checker`):
the result is stored on the action (`rollback_result`) and as a `verify_rollback`
attempt. The status stays `reverted` either way: cleanup and reset must work even
when the target cannot be read, and the check says honestly whether it could tell.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..incidents.risk import refresh_risk, scenario_threshold
from ..models import APPLIED_RESPONSE_STATUSES, Incident, ResponseAction, ResponseAttempt, ResponseStatus

# Statuses that mean the action may be applied on the target (Phase 3 adds
# inconclusive and rollback_failed: a reset undoes those too).
APPLIED = APPLIED_RESPONSE_STATUSES

# checker(action) -> {"outcome": "passed" | "failed" | "inconclusive", ...}
Checker = Callable[[ResponseAction], dict[str, Any]]


def mark_reverted(
    session: Session,
    *,
    lab_id: uuid.UUID,
    trigger: str,
    actor: str,
    actions: Optional[tuple[str, ...]] = None,
    checker: Optional[Checker] = None,
) -> list[ResponseAction]:
    """Every applied response in this lab becomes `reverted`, with one audit row each.

    It is per lab, not per run, because the target's rate limit is one setting:
    turning it off undoes every response that turned it on. `actions` limits it
    to the responses a cleanup step actually undid (turning the rate limit off
    does not restart a stopped container); None means all of them (lab reset).
    """
    from ..response.engine import release_lock  # late: the engine imports the models this module imports

    query = (
        select(ResponseAction)
        .join(Incident, ResponseAction.incident_id == Incident.id)
        .where(Incident.lab_id == lab_id, ResponseAction.status.in_(APPLIED))
    )
    if actions is not None:
        query = query.where(ResponseAction.action.in_(actions))
    rows = list(session.scalars(query))
    for row in rows:
        before = row.status
        check = _check(session, row, actor, checker)
        row.status = ResponseStatus.reverted.value
        row.rolled_back_at = datetime.now(timezone.utc)
        row.rollback_result = {"by": trigger, "verified": check.get("outcome") == "passed" if check else None,
                               "check": check}
        release_lock(session, row)
        audit.record(
            session,
            actor=actor,
            action="response.reverted",
            object_type="response_action",
            object_id=str(row.id),
            detail={
                "incident_id": str(row.incident_id),
                "action": row.action,
                "trigger": trigger,
                "status_before": before,
                "check": check,
            },
        )
    if rows:
        # A reverted response no longer lowers the risk score: recompute it, and its
        # explanation now says the response was reverted and by what.
        session.flush()
        for incident in {row.incident_id: row.incident for row in rows}.values():
            refresh_risk(
                session, incident, scenario_threshold(session, incident),
                trigger="response_reverted", actor=actor,
            )
    return rows


def _check(session: Session, row: ResponseAction, actor: str, checker: Optional[Checker]) -> Optional[dict[str, Any]]:
    if checker is None:
        return None
    started = datetime.now(timezone.utc)
    try:
        result = checker(row)
    except Exception as exc:  # a check must never break cleanup or reset
        result = {"outcome": "inconclusive", "error": str(exc)}
    session.add(ResponseAttempt(action_id=row.id, kind="verify_rollback", actor=actor, started_at=started,
                                finished_at=datetime.now(timezone.utc), outcome=result.get("outcome"),
                                result=result, error=result.get("error")))
    return result


def baseline_checker(target_client=None, lab_adapter=None, container_services: tuple[str, ...] = ()) -> Checker:
    """Check that a lab is back at its baseline for one reverted response:
    the rate limit is off, the suspended test account is enabled again, or the test
    container (recreated) is running."""

    def check(row: ResponseAction) -> dict[str, Any]:
        if row.action == "temporary_rate_limit":
            if target_client is None:
                return {"outcome": "inconclusive", "error": "no client to read the rate limit"}
            setting = target_client.get_rate_limit()
            return {"check": "rate_limit_off", "found": setting,
                    "outcome": "passed" if setting.get("enabled") is False else "failed"}
        if row.action == "suspend_test_account":
            username = (row.parameters or {}).get("username")
            if target_client is None or not username:
                return {"outcome": "inconclusive", "error": "no client or account to read"}
            account = target_client.get_account(username)
            return {"check": "account_enabled", "found": account,
                    "outcome": "passed" if account.get("disabled") is False else "failed"}
        if row.action == "stop_container":
            if lab_adapter is None:
                return {"outcome": "inconclusive", "error": "no lab adapter to inspect the test container"}
            rows = [c for c in lab_adapter.status() if c.service in container_services]
            running = [c.name for c in rows if c.state == "running"]
            return {"check": "test_container_running", "running": running,
                    "outcome": "passed" if rows and len(running) == len(rows) else "failed"}
        return {"outcome": "inconclusive", "error": f"no baseline check for {row.action}"}

    return check
