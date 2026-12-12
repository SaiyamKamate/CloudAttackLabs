"""The AWS IAM lab's recovery gates and cleanup decision, shared by run start, cleanup and
the response engine.

Two things keep the lab from being used again until a person has verified it:
- a run whose last cleanup needs a person (`summary.cleanup.requires_manual`, set by
  Phase 3 cleanup: uncertain, requarantined, baseline_mismatch, ownership_ambiguous, ...);
  only a later 'restored' cleanup of that same run clears it;
- a quarantine response that is (or may be) still applied: executed, verified,
  inconclusive or rollback_failed. A verified rollback or a 'restored' cleanup clears it.

What cleanup may do with AWSDenyAll comes from `cleanup_decision`: it may detach it only
when the platform's ownership is established (cloud_lab/ownership.py).
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Callable, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import APPLIED_RESPONSE_STATUSES, Incident, ResponseAction, ResponseAttempt, ScenarioRun
from . import ownership

QUARANTINE_ACTION = "quarantine_iam_role"
OWNERSHIP_PENDING = "ownership_pending"      # a cleanup cause: retry later, no person needed
OWNERSHIP_AMBIGUOUS = "ownership_ambiguous"  # a cleanup cause: a person decides

# The ownership re-check after a detach (ownership.py, point 3), on run.summary[RECHECK_KEY].
RECHECK_KEY = "ownership_recheck"
RECHECK_DUE = "due"              # not yet confirmed: new runs wait; POST .../cleanup re-checks
RECHECK_CONFIRMED = "confirmed"  # owned over the whole window: nothing more to do
RECHECK_FAILED = "failed"        # a foreign, missing or unidentified write: a person decides


def _recheck(run: ScenarioRun) -> Optional[dict]:
    value = run.summary.get(RECHECK_KEY) if isinstance(run.summary, dict) else None
    return value if isinstance(value, dict) else None


def recheck_due(run: ScenarioRun) -> bool:
    return (_recheck(run) or {}).get("status") == RECHECK_DUE


def blocking_reason(run: ScenarioRun) -> Optional[str]:
    """Why this run keeps the lab from being used, or None."""
    recheck = _recheck(run)
    if recheck and recheck.get("status") == RECHECK_DUE:
        return (f"the platform detached AWSDenyAll and its ownership must be re-checked in CloudTrail after "
                f"{recheck.get('after')} (POST /api/v1/runs/{run.id}/cleanup)")
    if recheck and recheck.get("status") == RECHECK_FAILED:
        return "the ownership re-check after a detach found a write by someone else; a person must decide"
    cleanup = run.summary.get("cleanup") if isinstance(run.summary, dict) else None
    if isinstance(cleanup, dict) and cleanup.get("requires_manual"):
        return f"its cleanup stopped at '{cleanup.get('stage')}', which needs a person"
    return None


def run_needing_recovery(session: Session, lab_id: uuid.UUID) -> Optional[ScenarioRun]:
    for run in session.scalars(
        select(ScenarioRun).where(ScenarioRun.lab_id == lab_id).order_by(ScenarioRun.started_at)
    ):
        if blocking_reason(run):
            return run
    return None


def require_recheck(run: ScenarioRun, *, detached_at: datetime, settle_seconds: float, by: str) -> None:
    """After the platform detached AWSDenyAll on an `owned` verdict (ownership.py, point 3)."""
    from datetime import timedelta

    run.summary = {**(run.summary or {}), RECHECK_KEY: {
        "status": RECHECK_DUE, "by": by, "detached_at": detached_at.isoformat(),
        "after": (detached_at + timedelta(seconds=settle_seconds)).isoformat()}}


def record_recheck(run: ScenarioRun, status: str, verdict: dict[str, Any], *, now: datetime) -> None:
    run.summary = {**(run.summary or {}), RECHECK_KEY: {
        **(_recheck(run) or {}), "status": status, "checked_at": now.isoformat(),
        "verdict": verdict.get("verdict"), "reason": verdict.get("reason"),
        "foreign": verdict.get("foreign"), "missing": verdict.get("missing"),
        "unidentified": verdict.get("unidentified"), "retry_after": verdict.get("retry_after")}}


def _may_have_written(attempt: ResponseAttempt) -> bool:
    """An execute attempt that may have reached AWS: not finished (crash), interrupted, done,
    or failed for any reason but a refusal made before the call."""
    if attempt.kind != "execute":
        return False
    if attempt.outcome == "failed":
        return not (attempt.result or {}).get("refused")
    return True


def applied_quarantines(session: Session, lab_id: uuid.UUID) -> list[ResponseAction]:
    return list(session.scalars(
        select(ResponseAction).join(Incident, ResponseAction.incident_id == Incident.id)
        .where(Incident.lab_id == lab_id, ResponseAction.action == QUARANTINE_ACTION,
               ResponseAction.status.in_(APPLIED_RESPONSE_STATUSES))
        .order_by(ResponseAction.requested_at)
    ))


def quarantines_of_run(session: Session, run_id: uuid.UUID) -> list[ResponseAction]:
    return list(session.scalars(
        select(ResponseAction).join(Incident, ResponseAction.incident_id == Incident.id)
        .where(Incident.run_id == run_id, ResponseAction.action == QUARANTINE_ACTION)
        .order_by(ResponseAction.requested_at)
    ))


def cleanup_decision(session: Session, run: ScenarioRun, cloudtrail_client: Callable[[], Any], *,
                     now: datetime, settle_seconds: float) -> dict[str, Any]:
    """How cleanup treats AWSDenyAll for this run:
    - `preexisting` (True / False / None) and `keep` go to experiment.reset_lab_role;
    - `cause` names why AWSDenyAll may not be lifted (pending or ambiguous ownership);
    - `ownership` is the verdict with its evidence, for the run summary and the audit row.
    Only an `owned` verdict lets cleanup detach AWSDenyAll. With no platform write at all,
    any AWSDenyAll found is someone else's and is left exactly as it is (`keep`): that is
    also the case of a quarantine response refused because AWSDenyAll was already there."""
    recorded = (run.parameters or {}).get("quarantine_preexisting")
    if not isinstance(recorded, bool):
        return {"preexisting": None, "keep": False, "cause": None, "ownership": None,
                "basis": "the pre-flight state was not recorded"}
    if recorded:
        return {"preexisting": True, "keep": False, "cause": None, "ownership": None,
                "basis": "AWSDenyAll was attached before the run"}
    for action in quarantines_of_run(session, run.id):
        if any(a.kind == "execute" for a in action.attempts) and \
                not isinstance((action.pre_state or {}).get("quarantine_attached"), bool):
            return {"preexisting": None, "keep": False, "cause": None, "ownership": None,
                    "basis": f"response {action.id} ran without a captured pre-response state"}
    verdict = ownership.assess(session, run, cloudtrail_client, now=now, settle_seconds=settle_seconds)
    if verdict["verdict"] == ownership.NONE and any(
            _may_have_written(a) for action in quarantines_of_run(session, run.id) for a in action.attempts):
        # The crash window (ownership.py, point 1): a response may have attached AWSDenyAll
        # and lost its ledger rows. Never "someone else's"; never lifted on a guess.
        reason = ("a quarantine response's AttachRolePolicy may have reached AWS but no AWSDenyAll write is "
                  "recorded for this run (the backend may have stopped before recording it)")
        return {"preexisting": None, "keep": False, "cause": OWNERSHIP_AMBIGUOUS,
                "ownership": {**verdict, "verdict": ownership.AMBIGUOUS, "reason": reason}, "basis": reason}
    if verdict["verdict"] == ownership.NONE:
        return {"preexisting": False, "keep": True, "cause": None, "ownership": verdict,
                "basis": "the platform never attached AWSDenyAll for this run: any found is someone else's"}
    if verdict["verdict"] == ownership.OWNED:
        return {"preexisting": False, "keep": False, "cause": None, "ownership": verdict,
                "basis": "the platform's ownership of AWSDenyAll is established in CloudTrail"}
    cause = OWNERSHIP_PENDING if verdict["verdict"] == ownership.PENDING else OWNERSHIP_AMBIGUOUS
    return {"preexisting": None, "keep": False, "cause": cause, "ownership": verdict, "basis": verdict["reason"]}
