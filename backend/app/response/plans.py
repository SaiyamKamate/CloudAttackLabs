"""A plan's status is always derived from its actions, never set by hand.

One failed, inconclusive, skipped or expired action can never leave a plan
`completed`: that needs every action that ran to have been verified (later
reverting or rolling it back does not undo that it worked).
"""
from __future__ import annotations

from ..models import PlanStatus, ResponseStatus

S = ResponseStatus
WAITING = {S.pending_approval.value}
IN_FLIGHT = {S.approved.value, S.executed.value}
SUCCEEDED = {S.verified.value, S.reverted.value, S.rolled_back.value}
BAD = {S.failed.value, S.inconclusive.value, S.rollback_failed.value, S.skipped.value, S.expired.value}


def derive_plan_status(statuses: list[str], *, cancelled: bool = False) -> str:
    if not statuses:
        return PlanStatus.cancelled.value if cancelled else PlanStatus.draft.value
    if S.proposed.value in statuses:
        return PlanStatus.draft.value
    started = any(s in IN_FLIGHT | SUCCEEDED | BAD - {S.expired.value, S.skipped.value} for s in statuses)
    if any(s in IN_FLIGHT for s in statuses) or (started and any(s in WAITING for s in statuses)):
        return PlanStatus.in_progress.value
    if any(s in WAITING for s in statuses):
        return PlanStatus.pending_approval.value
    if any(s in SUCCEEDED for s in statuses):
        if all(s in SUCCEEDED for s in statuses):
            return PlanStatus.completed.value
        return PlanStatus.partially_completed.value  # failed, inconclusive, skipped, rejected or cancelled
    if started:  # something ran and none of it was verified
        return PlanStatus.failed.value
    # Nothing ran: every action was rejected, cancelled, expired or skipped.
    if S.rejected.value in statuses:
        return PlanStatus.rejected.value
    return PlanStatus.cancelled.value
