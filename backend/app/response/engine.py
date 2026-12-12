"""The response engine: plans, previews, approvals, guarded execution, verification, rollback.

Provider-neutral: what to change on a target is in the adapters (adapters.py);
what may be changed, by whom and when is decided here. Safety rules enforced here:

- Nothing touches a target until a person approved the action, and the approval
  is bound to the preview the person saw (its fingerprint). If the action no
  longer matches its source (the scenario's response or a policy rule), it is
  refused as out of date and must be requested again.
- Every execution passes the guard first: lab and target resolved from the
  incident (never from a request), lab running, a registered target's active
  authorization, URL policy, `response:` capability and lab flag, the execution
  limit, and the resource lock (one change in effect per shared setting).
- Separation of duties (policy): the requester cannot approve; an admin may, as
  an audited override with a reason.
- Outcomes are never assumed: `executed` is not `verified`, an uncertain check is
  `inconclusive`, a rollback is `rolled_back` only after the restored state was
  verified. Failed or inconclusive actions never lower the risk score.
- Every transition is committed with its audit row; every attempt is recorded
  with what was sent and what came back (never a secret).
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Optional

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import audit
from ..config import DEFAULT_TEST_ACCOUNTS
from ..models import (
    APPLIED_RESPONSE_STATUSES,
    Incident,
    IncidentStatus,
    Lab,
    LabStatus,
    PlanStatus,
    ResponseAction,
    ResponseApproval,
    ResponseAttempt,
    ResponsePlan,
    ResponseRecommendation,
    ResponseResourceLock,
    ResponseStatus,
    RiskTrigger,
    Role,
    ScenarioRun,
    User,
)
from ..schemas.scenario import ScenarioDefinition
from .adapters import FAILED, INCONCLUSIVE, PASSED, ActionContext, get_adapter
from .catalog import EVIDENCE_BOUND, ActionSpec, get_spec
from .errors import ResponseRefused
from .plans import derive_plan_status
from .policy import ResponsePolicy, get_response_policy

log = logging.getLogger("cloudattacklab.responses")

SCENARIO_SOURCE = "scenario_response"
AWS_ADAPTER = "aws_iam_quarantine"   # serialized by the lab's role lock, not the decision lock
EXECUTION_LOCK_WAIT_SECONDS = 600     # an approved AWS action waits this long for the role lock
# Actions checked against the target before they can even be requested.
VALIDATED_ON_REQUEST = frozenset({"stop_container", "quarantine_iam_role"})
# Actions still waiting or in flight; an incident may have only one plan containing such actions.
OPEN = (
    ResponseStatus.proposed.value,
    ResponseStatus.pending_approval.value,
    ResponseStatus.approved.value,
    ResponseStatus.executed.value,
)
LEGACY_OPEN = (
    ResponseStatus.pending_approval.value,
    ResponseStatus.approved.value,
    ResponseStatus.executed.value,
    ResponseStatus.verified.value,
    ResponseStatus.inconclusive.value,
)
OPEN_PLANS = (PlanStatus.draft.value, PlanStatus.pending_approval.value, PlanStatus.in_progress.value)
ROLLBACK_FROM = (ResponseStatus.verified.value, ResponseStatus.inconclusive.value, ResponseStatus.rollback_failed.value)

# One decision at a time in this process; the database rows decide the rest.
_decision_lock = threading.Lock()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def fingerprint(action: str, parameters: dict[str, Any], adapter: str, resource_key: str,
                target_ref: dict[str, Any]) -> str:
    """What an approval is bound to: the action, its parameters and exactly what it acts on."""
    blob = json.dumps({"action": action, "parameters": parameters, "adapter": adapter,
                       "resource_key": resource_key, "target_ref": target_ref}, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


class ResponseEngine:
    def __init__(
        self,
        session: Session,
        scenarios,                      # ScenarioEngine
        target_clients: dict[str, Any],
        *,
        lab_adapter=None,
        container_targets: Optional[dict[str, str]] = None,
        settings=None,
        client_factory=None,
        user: Optional[User] = None,
        actor: Optional[str] = None,
        policy: Optional[ResponsePolicy] = None,
        clock: Callable[[], datetime] = utcnow,
        sleep: Optional[Callable[[float], None]] = None,
        aws_clients: Optional[Callable[[], Any]] = None,   # the AWS IAM lab only (cloud_lab.aws.AwsClients)
        aws_sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        self.session = session
        self.scenarios = scenarios
        self.target_clients = target_clients
        self.lab_adapter = lab_adapter
        self.container_targets = container_targets or {}
        self.settings = settings
        self.client_factory = client_factory
        self.user = user
        self.actor = actor or (user.username if user is not None else audit.ANONYMOUS_ACTOR)
        self.role = (user.role if user is not None else Role.viewer.value)
        self.policy = policy or get_response_policy()
        self.clock = clock
        self.sleep = sleep
        self.aws_clients = aws_clients
        self.aws_sleep = aws_sleep

    # ======================================================================== read
    def get(self, action_id: uuid.UUID) -> ResponseAction:
        row = self.session.get(ResponseAction, action_id)
        if row is None:
            raise ResponseRefused(404, "response_not_found", f"No response with id {action_id}.")
        self._expire_if_stale(row)
        return row

    def get_plan(self, plan_id: uuid.UUID) -> ResponsePlan:
        plan = self.session.get(ResponsePlan, plan_id)
        if plan is None:
            raise ResponseRefused(404, "plan_not_found", f"No response plan with id {plan_id}.")
        for action in plan.actions:
            self._expire_if_stale(action)
        return plan

    def list(self, *, status: Optional[str] = None, incident_id: Optional[uuid.UUID] = None,
             plan_id: Optional[uuid.UUID] = None, limit: int = 200) -> list[ResponseAction]:
        query = select(ResponseAction)
        if status is not None:
            query = query.where(ResponseAction.status == status)
        if incident_id is not None:
            query = query.where(ResponseAction.incident_id == incident_id)
        if plan_id is not None:
            query = query.where(ResponseAction.plan_id == plan_id)
        rows = list(self.session.scalars(query.order_by(ResponseAction.requested_at.desc()).limit(limit)))
        for row in rows:
            self._expire_if_stale(row)
        return rows

    # ======================================================================== request
    def request_from_scenario(self, incident_id: uuid.UUID) -> ResponseAction:
        """POST /incidents/{id}/responses: the scenario's own response as a one-action plan,
        previewed and waiting for approval. Nothing is changed on the target."""
        incident = self._open_incident(incident_id)
        scenario = self._scenario_for(incident)
        action, parameters = self._scenario_action(scenario, incident)
        spec = get_spec(action)
        with _decision_lock:
            existing = self.session.scalars(
                select(ResponseAction).where(ResponseAction.incident_id == incident.id,
                                             ResponseAction.status.in_(LEGACY_OPEN))
            ).first()
            if existing is not None:
                raise ResponseRefused(409, "response_already_open",
                                      f"Incident {incident.id} already has a response that is {existing.status}.")
            self._refuse_open_plan(incident)
            ctx = self._context(incident, scenario, spec, execution=False)
            if action in VALIDATED_ON_REQUEST:
                get_adapter(spec.adapter).validate(spec, parameters, ctx)  # 409 if it could not run now
            plan = self._new_plan(incident)
            row = self._new_action(plan, incident, spec, parameters, ctx, sequence=1,
                                   source={"kind": "scenario", "rule_id": SCENARIO_SOURCE, "scenario_id": scenario.id})
            self._submit_action(row, spec, parameters, ctx, scenario)
            self._audit(row, "response.requested", {"scenario_id": scenario.id, "parameters": parameters,
                                                    "plan_id": str(plan.id)})
            self._refresh_plan(plan)
            self.session.commit()
        return row

    # ======================================================================== plans
    def create_plan(self, incident_id: uuid.UUID, recommendation_ids: list[uuid.UUID]) -> ResponsePlan:
        """A draft plan from recommendations, in the given order. Nothing is previewed or changed yet."""
        incident = self._open_incident(incident_id)
        scenario = self._scenario_for(incident)
        if not recommendation_ids:
            raise ResponseRefused(422, "no_actions", "Choose at least one recommendation.")
        if len(set(recommendation_ids)) != len(recommendation_ids):
            raise ResponseRefused(422, "duplicate_actions", "A recommendation can be in a plan once.")
        recs = []
        for rec_id in recommendation_ids:
            rec = self.session.get(ResponseRecommendation, rec_id)
            if rec is None or rec.incident_id != incident.id:
                raise ResponseRefused(404, "recommendation_not_found",
                                      f"No recommendation {rec_id} for incident {incident.id}.")
            if rec.blocked_reason:
                raise ResponseRefused(409, "recommendation_blocked", f"{rec.action}: {rec.blocked_reason}")
            recs.append(rec)
        if len({r.action for r in recs}) != len(recs):
            raise ResponseRefused(422, "duplicate_actions", "A plan can contain each action once.")
        with _decision_lock:
            self._refuse_open_plan(incident)
            # A recommendation is a snapshot: re-check that its action is not already waiting or in effect.
            for rec in recs:
                current = self.session.scalars(
                    select(ResponseAction).where(
                        ResponseAction.incident_id == incident.id, ResponseAction.action == rec.action,
                        ResponseAction.status.in_(OPEN + APPLIED_RESPONSE_STATUSES))
                ).first()
                if current is not None:
                    raise ResponseRefused(409, "already_in_effect",
                                          f"{rec.action} is already {current.status} for this incident (response "
                                          f"{current.id}); ask for new recommendations.")
            plan = self._new_plan(incident)
            previous: Optional[ResponseAction] = None
            for sequence, rec in enumerate(recs, start=1):
                spec = get_spec(rec.action)
                if spec.action in EVIDENCE_BOUND:
                    # Derived from the evidence again; it must still name what was recommended.
                    parameters = self._action_parameters(spec, {}, scenario, incident)
                    if parameters != dict(rec.parameters):
                        raise ResponseRefused(409, "recommendation_out_of_date",
                                              f"The incident's evidence no longer matches recommendation {rec.id}; "
                                              "ask for new recommendations.")
                else:
                    parameters = self._action_parameters(spec, dict(rec.parameters), scenario, incident)
                ctx = self._context(incident, scenario, spec, execution=False)
                row = self._new_action(plan, incident, spec, parameters, ctx, sequence=sequence,
                                       source={"kind": "policy" if rec.rule_id != SCENARIO_SOURCE else "scenario",
                                               "rule_id": rec.rule_id, "scenario_id": scenario.id},
                                       recommendation=rec)
                row.status = ResponseStatus.proposed.value
                if previous is not None:
                    row.depends_on = [str(previous.id)]
                previous = row
            self._refresh_plan(plan)
            audit.record(self.session, actor=self.actor, action="response.plan_created", object_type="response_plan",
                         object_id=str(plan.id),
                         detail={"incident_id": str(incident.id), "actions": [r.action for r in recs]})
            self.session.commit()
        return plan

    def submit_plan(self, plan_id: uuid.UUID) -> ResponsePlan:
        """Preview every action and ask for approval. Refused as a whole if one action cannot run."""
        with _decision_lock:
            plan = self.get_plan(plan_id)
            self.session.refresh(plan)
            if plan.status != PlanStatus.draft.value:
                raise ResponseRefused(409, "plan_not_draft", f"Plan {plan.id} is {plan.status}; only a draft is submitted.")
            incident = self._open_incident(plan.incident_id)
            scenario = self._scenario_for(incident)
            for row in plan.actions:
                spec = get_spec(row.action)
                parameters = dict(row.parameters)
                ctx = self._context(incident, scenario, spec, execution=False)
                if row.action in VALIDATED_ON_REQUEST:
                    get_adapter(spec.adapter).validate(spec, parameters, ctx)
                self._submit_action(row, spec, parameters, ctx, scenario)
                self._audit(row, "response.requested", {"scenario_id": scenario.id, "parameters": parameters,
                                                        "plan_id": str(plan.id), "sequence": row.sequence})
            self._refresh_plan(plan)
            self._plan_audit(plan, "response.plan_submitted", {})
            self.session.commit()
        return plan

    def cancel_plan(self, plan_id: uuid.UUID, reason: Optional[str]) -> ResponsePlan:
        with _decision_lock:
            plan = self.get_plan(plan_id)
            self.session.refresh(plan)
            creator = plan.created_by == self.actor
            if not creator and not self._has_role(Role.approver):
                raise ResponseRefused(403, "forbidden", "Only the plan's creator or an approver may cancel it.")
            cancellable = [a for a in plan.actions
                           if a.status in (ResponseStatus.proposed.value, ResponseStatus.pending_approval.value)]
            if not cancellable:
                raise ResponseRefused(409, "nothing_to_cancel", f"Plan {plan.id} has no action waiting to run.")
            for action in cancellable:
                action.status = ResponseStatus.cancelled.value
                self._audit(action, "response.cancelled", {"reason": reason})
            plan.cancelled_by, plan.cancel_reason = self.actor, reason
            self._refresh_plan(plan)
            self._plan_audit(plan, "response.plan_cancelled", {"reason": reason, "cancelled": len(cancellable)})
            self.session.commit()
        return plan

    def approve_plan(self, plan_id: uuid.UUID, reason: Optional[str]) -> ResponsePlan:
        """Approve and run every waiting action in order; stops where a failed action stops the plan."""
        plan = self.get_plan(plan_id)
        for action in list(plan.actions):
            self.session.refresh(action)
            if action.status == ResponseStatus.pending_approval.value:
                if get_spec(action.action).strict_separation:
                    # Never approved as part of a plan: it needs its own decision
                    # (POST /responses/{id}/approve). Later actions wait for it, in order.
                    break
                self.approve(action.id, reason=reason)
        self.session.refresh(plan)
        return plan

    def reject_plan(self, plan_id: uuid.UUID, reason: Optional[str]) -> ResponsePlan:
        if not reason or not reason.strip():
            raise ResponseRefused(422, "reason_required", "Give a reason for rejecting the plan.")
        plan = self.get_plan(plan_id)
        rejected = 0
        for action in list(plan.actions):
            self.session.refresh(action)
            if action.status == ResponseStatus.pending_approval.value:
                self.reject(action.id, reason=reason)
                rejected += 1
        if not rejected:
            raise ResponseRefused(409, "nothing_to_reject", f"Plan {plan.id} has no action waiting for approval.")
        self.session.refresh(plan)
        return plan

    # ======================================================================== decide
    def reject(self, action_id: uuid.UUID, *, reason: Optional[str] = None) -> ResponseAction:
        with _decision_lock:
            row = self._pending(action_id)
            if row.plan is not None and len(row.plan.actions) > 1 and not (reason and reason.strip()):
                raise ResponseRefused(422, "reason_required", "Give a reason for rejecting an action of a plan.")
            row.status = ResponseStatus.rejected.value
            row.decided_at = self.clock()
            row.decided_by = self.actor
            row.approvals.append(ResponseApproval(decision="rejected", decided_by=self.actor, role=self.role,
                                                  reason=reason, preview_fingerprint=row.impact_fingerprint,
                                                  decided_at=row.decided_at))
            self._audit(row, "response.rejected", {"decided_by": self.actor, "reason": reason})
            self._skip_dependents(row)
            self._refresh_plan(row.plan)
            self.session.commit()
        return row

    def approve(self, action_id: uuid.UUID, *, reason: Optional[str] = None, wait: bool = True,
                runner: Optional[Callable[[uuid.UUID], None]] = None) -> ResponseAction:
        """Approve; once enough people approved, execute and verify (synchronously unless wait=False)."""
        with _decision_lock:
            row = self._pending(action_id)
            incident = self.session.get(Incident, row.incident_id)
            scenario = self._scenario_for(incident)
            spec = get_spec(row.action)
            self._refuse_out_of_order(row)
            self._refuse_out_of_date(row, scenario, spec)
            rule = self.policy.approval_for(spec.disruptive)
            if spec.strict_separation and not (reason and reason.strip()):
                raise ResponseRefused(422, "reason_required",
                                      f"Approving {row.action} needs a reason: it changes a cloud account's IAM.")
            decision = self._decide(row, rule, reason, spec)
            separation = self._refuse_conflicts(row, incident) if spec.strict_separation else None
            approvals = [a for a in row.approvals if a.decision in ("approved", "overridden")]
            if any(a.decided_by == self.actor for a in approvals):
                raise ResponseRefused(409, "already_approved", f"{self.actor} already approved response {row.id}.")
            ctx = self._context(incident, scenario, spec, execution=True)  # the guard
            parameters = dict(row.parameters)
            adapter = get_adapter(spec.adapter)
            adapter.validate(spec, parameters, ctx)
            self._refuse_drift(row, spec, parameters, ctx)
            self._refuse_over_limit(incident)
            now = self.clock()
            row.approvals.append(ResponseApproval(decision=decision, decided_by=self.actor, role=self.role,
                                                  reason=reason, preview_fingerprint=row.impact_fingerprint,
                                                  decided_at=now))
            if len(approvals) + 1 < rule.approvals_required:
                self._audit(row, "response.approval_recorded",
                            {"decided_by": self.actor, "approvals": len(approvals) + 1,
                             "required": rule.approvals_required})
                self.session.commit()
                return row
            self._acquire_lock(row)
            row.status = ResponseStatus.approved.value
            row.decided_at = now
            row.decided_by = self.actor
            # An override (an admin approving their own request) is recorded here, with its reason,
            # and in response_approvals as decision "overridden".
            self._audit(row, "response.approved", {"decided_by": self.actor, "reason": reason, "decision": decision,
                                                   "requested_by": row.requested_by,
                                                   "preview_fingerprint": row.impact_fingerprint,
                                                   **({"separation": separation} if separation else {})})
            self._refresh_plan(row.plan)
            self.session.commit()
            if not wait:
                (runner or self._run_in_background)(row.id)
                return row
            if spec.adapter != AWS_ADAPTER:
                self._execute(row, incident, scenario, spec, ctx)
                return row
        # The AWS IAM lab: the decision is recorded (approved, the resource lock held); the
        # execution and its IAM polling run under the lab's role lock, not the decision lock.
        self._execute_serialized(row.id)
        self.session.refresh(row)
        return row

    def _execute_serialized(self, action_id: uuid.UUID) -> None:
        """Execute an approved AWS IAM lab action exactly once, under the role lock: the guard
        and the target are checked again inside the lock (a cleanup may have run meanwhile)."""
        row = self.get(action_id)
        incident = self.session.get(Incident, row.incident_id)
        try:
            guard = self._role(incident.lab_id, wait=EXECUTION_LOCK_WAIT_SECONDS)
            guard.__enter__()
        except ResponseRefused as exc:
            self._fail(row, {"stage": "execute", "passed": False, "refused": True, "error": exc.detail})
            return
        try:
            self.session.refresh(row)
            if row.status != ResponseStatus.approved.value or any(a.kind == "execute" for a in row.attempts):
                return  # already executed or decided otherwise: never twice
            scenario = self._scenario_for(incident)
            spec = get_spec(row.action)
            parameters = dict(row.parameters)
            try:
                ctx = self._context(incident, scenario, spec, execution=True)
                get_adapter(spec.adapter).validate(spec, parameters, ctx)
                self._refuse_drift(row, spec, parameters, ctx)
            except ResponseRefused as exc:
                self._fail(row, {"stage": "execute", "passed": False, "refused": True, "error": exc.detail})
                return
            ctx.aws.ledger.by = f"response:{row.id}"
            self._execute(row, incident, scenario, spec, ctx)
        finally:
            guard.__exit__(None, None, None)

    # ======================================================================== verify / rollback
    def verify_again(self, action_id: uuid.UUID) -> ResponseAction:
        """Run the verification once more (an inconclusive or verified action)."""
        lab_id = self._serialized_lab(action_id)
        if lab_id is not None:
            with self._role(lab_id):
                return self._verify_again_aws(action_id)
        with _decision_lock:
            row = self.get(action_id)
            self.session.refresh(row)
            if row.status not in (ResponseStatus.verified.value, ResponseStatus.inconclusive.value):
                raise ResponseRefused(409, "not_verifiable", f"Response {row.id} is {row.status}; nothing to verify.")
            incident = self.session.get(Incident, row.incident_id)
            scenario = self._scenario_for(incident)
            spec = get_spec(row.action)
            ctx = self._context(incident, scenario, spec, execution=True)
            self._verify(row, incident, scenario, spec, ctx)
        return row

    def _verify_again_aws(self, action_id: uuid.UUID) -> ResponseAction:
        """A read-only re-check of the AWS IAM lab role as it is now (no active authorization
        needed: nothing is changed). The status becomes what is true now; the earlier checks
        stay as attempts. A change of status reassesses the risk."""
        row = self.get(action_id)
        self.session.refresh(row)
        if row.status not in (ResponseStatus.verified.value, ResponseStatus.inconclusive.value):
            raise ResponseRefused(409, "not_verifiable", f"Response {row.id} is {row.status}; nothing to verify.")
        incident = self.session.get(Incident, row.incident_id)
        scenario = self._scenario_for(incident)
        spec = get_spec(row.action)
        ctx = self._context(incident, scenario, spec, execution=False)
        before = row.status
        self._verify(row, incident, scenario, spec, ctx)
        self.session.refresh(row)
        if row.status != before and row.status != ResponseStatus.verified.value:
            self._refresh_risk(incident, scenario, RiskTrigger.response_reverified.value)
            self.session.commit()
        return row

    def rollback(self, action_id: uuid.UUID, *, reason: Optional[str]) -> ResponseAction:
        """Undo an applied action, restoring the state captured before it ran, and verify the result."""
        if not reason or not reason.strip():
            raise ResponseRefused(422, "reason_required", "Give a reason for the rollback.")
        lab_id = self._serialized_lab(action_id)
        if lab_id is not None:
            # The AWS IAM lab: the role lock, not the engine's decision lock, is held through the
            # IAM polling; it also serializes with cleanup, runs, executions and re-checks.
            with self._role(lab_id):
                return self._rollback(action_id, reason)
        with _decision_lock:
            return self._rollback(action_id, reason)

    def _serialized_lab(self, action_id: uuid.UUID) -> Optional[uuid.UUID]:
        """The lab whose role lock serializes this action (the AWS IAM lab), or None."""
        row = self.get(action_id)
        if get_spec(row.action).adapter != AWS_ADAPTER:
            return None
        incident = self.session.get(Incident, row.incident_id)
        return incident.lab_id if incident is not None else None

    @staticmethod
    def _role(lab_id, wait: float = 0):
        from ..cloud_lab import ownership

        class _Guard:
            def __enter__(self_inner):
                try:
                    ownership.acquire_role(lab_id, wait=wait)
                except ownership.RoleBusy as exc:
                    raise ResponseRefused(409, "lab_role_busy", str(exc)) from None

            def __exit__(self_inner, *exc):
                ownership.release_role(lab_id)
                return False
        return _Guard()

    def _rollback(self, action_id: uuid.UUID, reason: str) -> ResponseAction:
        row = self.get(action_id)
        self.session.refresh(row)
        if row.status not in ROLLBACK_FROM:
            raise ResponseRefused(409, "not_rollbackable", f"Response {row.id} is {row.status}; there is nothing to undo.")
        spec = get_spec(row.action)
        if not spec.reversible:
            raise ResponseRefused(409, "not_reversible", f"{row.action} cannot be rolled back.")
        if not row.pre_state or row.pre_state.get("captured") is False:
            raise ResponseRefused(409, "rollback_state_unknown",
                                  "The state before execution was not captured, so it cannot be restored. "
                                  "Use cleanup or a lab reset.")
        incident = self.session.get(Incident, row.incident_id)
        scenario = self._scenario_for(incident)
        ctx = self._context(incident, scenario, spec, execution=True)
        if ctx.aws is not None:
            self._refuse_unverified_recovery(incident)
            ctx.aws.ledger.by = f"response:{row.id}:rollback"
        adapter = get_adapter(spec.adapter)
        parameters = dict(row.parameters)
        adapter.check_rollback(spec, parameters, row.pre_state, ctx)  # refuses before anything changes
        self._audit(row, "response.rollback_requested", {"reason": reason})
        self.session.commit()

        attempt = self._start_attempt(row, "rollback")
        try:
            sent = adapter.rollback(spec, parameters, row.pre_state, ctx)
        except Exception as exc:  # refused or failed: the change may still be in effect
            where = getattr(exc, "result", None)
            where = where if isinstance(where, dict) else {}
            detail = {**where, "stage": "rollback", "cleanup_stage": where.get("stage"), "error": str(exc)}
            self._finish_attempt(attempt, "failed", detail, error=str(exc))
            return self._rollback_failed(row, detail)
        self._finish_attempt(attempt, "succeeded", sent)
        check = self._start_attempt(row, "verify_rollback")
        result = adapter.verify_rollback(spec, parameters, row.pre_state, ctx)
        self._finish_attempt(check, result.outcome, result.detail)
        if result.outcome != PASSED:
            return self._rollback_failed(row, {"stage": "verify_rollback", "outcome": result.outcome,
                                               **result.detail, "sent": sent})
        row.status = ResponseStatus.rolled_back.value
        row.rolled_back_at = self.clock()
        row.rollback_result = {"verified": True, "reason": reason, "sent": sent, "check": result.detail}
        if ctx.aws is not None and isinstance(sent, dict) and sent.get("lifted"):
            # Detached on an `owned` verdict: re-check ownership once CloudTrail has caught up.
            from ..cloud_lab import recovery

            run = self.session.get(ScenarioRun, incident.run_id)
            recovery.require_recheck(run, detached_at=self.clock(), by=f"response:{row.id}:rollback",
                                     settle_seconds=self.settings.aws_lab.ownership_settle_seconds)
        self._release_lock(row)
        self._audit(row, "response.rolled_back", {"reason": reason, "check": result.detail})
        self._refresh_plan(row.plan)
        self._refresh_risk(incident, scenario, RiskTrigger.response_rolled_back.value)
        self.session.commit()
        return row

    # ======================================================================== execution
    def _execute(self, row: ResponseAction, incident: Incident, scenario: ScenarioDefinition, spec: ActionSpec,
                 ctx: ActionContext) -> None:
        adapter = get_adapter(spec.adapter)
        parameters = dict(row.parameters)
        try:
            row.pre_state = adapter.capture_state(spec, parameters, ctx)
        except Exception as exc:  # the action can still run; it just cannot be rolled back
            row.pre_state = {"captured": False, "error": str(exc)}
        self.session.commit()
        if spec.requires_pre_state and (row.pre_state or {}).get("captured") is False:
            # Rollback and cleanup decide from this state: without it nothing is changed.
            self._fail(row, {"stage": "capture_state", "passed": False,
                             "error": f"the state before the response could not be captured, so nothing was "
                                      f"changed: {row.pre_state.get('error')}"})
            return

        attempt = self._start_attempt(row, "execute")
        try:
            sent = adapter.execute(spec, parameters, ctx)
        except ResponseRefused as exc:
            # refused: the adapter changed nothing (an AWS ownership decision relies on it)
            self._finish_attempt(attempt, "failed", {"stage": "execute", "refused": True}, error=exc.detail)
            self._fail(row, {"stage": "execute", "passed": False, "refused": True, "error": exc.detail})
            return
        except Exception as exc:  # never leave it "approved"
            self._finish_attempt(attempt, "failed", {"stage": "execute"}, error=str(exc))
            self._fail(row, {"stage": "execute", "passed": False, "error": str(exc)})
            return
        self._finish_attempt(attempt, "succeeded", sent)
        row.status = ResponseStatus.executed.value
        row.executed_at = self.clock()
        self._audit(row, "response.executed", sent)
        self.session.commit()
        self._verify(row, incident, scenario, spec, ctx)

    def _verify(self, row: ResponseAction, incident: Incident, scenario: ScenarioDefinition, spec: ActionSpec,
                ctx: ActionContext) -> None:
        adapter = get_adapter(spec.adapter)
        attempt = self._start_attempt(row, "verify")
        try:
            result = adapter.verify(spec, dict(row.parameters), ctx)
        except Exception as exc:
            from .adapters import Outcome
            result = Outcome(INCONCLUSIVE, {"check": spec.verification.check, "passed": False, "error": str(exc)})
        self._finish_attempt(attempt, result.outcome, result.detail, error=result.detail.get("error"))
        row.verified_at = self.clock()
        row.verification_result = result.detail
        if result.outcome == PASSED:
            row.status = ResponseStatus.verified.value
            self._audit(row, "response.verified", result.detail)
            self._refresh_plan(row.plan)
            self._refresh_risk(incident, scenario, RiskTrigger.response_verified.value)
            self.session.commit()
        elif result.outcome == INCONCLUSIVE:
            row.status = ResponseStatus.inconclusive.value
            self._audit(row, "response.verification_inconclusive", result.detail)
            self._skip_dependents(row)
            self._refresh_plan(row.plan)
            self.session.commit()
        else:
            self._fail(row, {"stage": "verify", **result.detail})

    def _run_in_background(self, action_id: uuid.UUID) -> None:
        """Execute an approved action on a thread with its own session (approve with wait=False)."""
        from ..db import get_engine

        engine_args = dict(scenarios=self.scenarios, target_clients=self.target_clients,
                           lab_adapter=self.lab_adapter, container_targets=self.container_targets,
                           settings=self.settings, client_factory=self.client_factory, actor=self.actor,
                           policy=self.policy, clock=self.clock, sleep=self.sleep,
                           aws_clients=self.aws_clients, aws_sleep=self.aws_sleep)
        bind = self.session.get_bind()

        def work() -> None:
            with Session(bind or get_engine(), expire_on_commit=False) as session:
                other = ResponseEngine(session, **engine_args)
                other.role = self.role
                try:
                    row = session.get(ResponseAction, action_id)
                    if get_spec(row.action).adapter == AWS_ADAPTER:
                        other._execute_serialized(action_id)
                        return
                    incident = session.get(Incident, row.incident_id)
                    scenario = other._scenario_for(incident)
                    spec = get_spec(row.action)
                    ctx = other._context(incident, scenario, spec, execution=True)
                    with _decision_lock:
                        other._execute(row, incident, scenario, spec, ctx)
                except Exception:
                    log.exception("background execution of response %s failed", action_id)
                    row = session.get(ResponseAction, action_id)
                    if row is not None and row.status == ResponseStatus.approved.value:
                        other._fail(row, {"stage": "execute", "passed": False, "error": "background execution failed"})

        threading.Thread(target=work, name=f"response-{action_id}", daemon=True).start()

    # ======================================================================== guard
    def _context(self, incident: Incident, scenario: ScenarioDefinition, spec: ActionSpec, *,
                 execution: bool) -> ActionContext:
        """Resolve what the action acts on, from the incident only. With execution=True, every
        rule that must hold before a change is checked (the guard)."""
        lab: Optional[Lab] = self.session.get(Lab, incident.lab_id) if incident.lab_id else None
        if lab is None:
            raise ResponseRefused(409, "no_lab", f"Incident {incident.id} is not linked to a lab.")
        username = self._username(scenario)
        sleep = self.sleep
        base = dict(lab_id=str(lab.id), lab_name=lab.name, username=username)
        if sleep is not None:
            base["sleep"] = sleep
        if spec.action == "stop_container":
            if scenario.target not in self.container_targets:
                raise ResponseRefused(409, "unknown_target", f"'{scenario.target}' is not a container target.")
            if self.lab_adapter is None:
                raise ResponseRefused(409, "no_lab_adapter", "stop_container needs the lab adapter.")
            if execution and lab.status != LabStatus.running.value:
                raise ResponseRefused(409, "lab_not_running", f"Lab '{lab.name}' is {lab.status}; start it before approving.")
            return ActionContext(target_name=scenario.target, registered=False, lab_adapter=self.lab_adapter,
                                 container_id=self._incident_container(incident), **base)
        if lab.environment == "aws" or spec.action == "quarantine_iam_role":
            return self._aws_context(incident, lab, scenario, spec, base, execution=execution)
        if lab.environment == "external":
            client, name = self._external_client(lab, scenario, spec, execution=execution)
            return ActionContext(target_name=name, registered=True, client=client, **base)
        if scenario.target != lab.target or lab.target not in self.target_clients:
            raise ResponseRefused(409, "unknown_target",
                                  f"'{scenario.target}' is not the configured target of lab '{lab.name}'.")
        if execution and lab.status != LabStatus.running.value:
            raise ResponseRefused(409, "lab_not_running", f"Lab '{lab.name}' is {lab.status}; start it before approving.")
        return ActionContext(target_name=lab.target, registered=False, client=self.target_clients[lab.target], **base)

    def _aws_context(self, incident: Incident, lab: Lab, scenario: ScenarioDefinition, spec: ActionSpec,
                     base: dict[str, Any], *, execution: bool) -> ActionContext:
        """The AWS IAM lab's guard. Every AWS read needs the switches (no AWS call is ever made
        without them); a change also needs the run finished, its experiment authorization
        active, and STS to report the monitor role in the authorization's account and region.
        The account comes from the authorization row, never from a request."""
        from ..cloud_lab import constants as cloud_constants
        from ..cloud_lab import experiment
        from ..cloud_lab.aws import AwsAccessError
        from ..models import AuthorizationStatus, CloudExperimentAuthorization
        from .aws_adapter import AwsActionContext

        if (spec.action != "quarantine_iam_role" or lab.environment != cloud_constants.LAB_ENVIRONMENT
                or scenario.type != "cloud" or lab.name != cloud_constants.LAB_NAME):
            raise ResponseRefused(409, "action_not_supported",
                                  "Only quarantine_iam_role acts on the AWS IAM lab, and only there.")
        aws = getattr(self.settings, "aws_lab", None)
        if aws is None or not aws.enabled:
            raise ResponseRefused(409, "aws_lab_disabled", "The AWS IAM lab is switched off (AWS_LAB_ENABLED).")
        if not aws.live_operations:
            raise ResponseRefused(409, "live_operations_disabled",
                                  "Live AWS operations are switched off (AWS_LIVE_OPERATIONS is not true).")
        run = self.session.get(ScenarioRun, incident.run_id) if incident.run_id else None
        try:
            authorization_id = uuid.UUID(str((run.parameters or {}).get("authorization_id"))) if run else None
        except ValueError:
            authorization_id = None
        row = self.session.get(CloudExperimentAuthorization, authorization_id) if authorization_id else None
        if row is None:
            raise ResponseRefused(409, "no_authorization", f"Incident {incident.id}'s run names no experiment "
                                                           "authorization.")
        if execution:
            if run.status in ("pending", "running"):
                raise ResponseRefused(409, "run_in_progress",
                                      f"Run {run.id} is {run.status}; wait for it (and its cleanup) to finish.")
            later = ScenarioRun.status.in_(("pending", "running"))
            if run.started_at is not None:
                later = or_(later, ScenarioRun.started_at > run.started_at)
            latest = self.session.scalars(select(ScenarioRun).where(
                ScenarioRun.lab_id == lab.id, ScenarioRun.id != run.id, later)).first()
            if latest is not None:
                raise ResponseRefused(409, "run_superseded",
                                      f"Run {latest.id} started after run {run.id}; a response to the earlier "
                                      "run's incident would act on the later run's role state.")
            if row.status != AuthorizationStatus.active.value or aware(row.expires_at) <= self.clock():
                raise ResponseRefused(409, "not_authorized",
                                      f"The run's experiment authorization is {row.status if row.status != 'active' else 'expired'}"
                                      "; executing or rolling back a response needs it active (cleanup does not).")
        if self.aws_clients is None:
            raise ResponseRefused(409, "aws_unavailable", "No AWS access is configured for the AWS IAM lab.")
        try:
            clients = self.aws_clients()
            identity = clients.identity()  # every AWS call, even a read, is in the authorized account only
        except AwsAccessError as exc:
            raise ResponseRefused(409, "aws_unavailable", str(exc)) from None
        problem = experiment.check_identity(identity)
        if problem or identity.account != row.account_id or identity.session_region != row.region:
            raise ResponseRefused(409, "aws_identity",
                                  problem or "AWS reports another account or region than the run's authorization.")
        evidence = sorted({str(event.event_id) for alert in incident.alerts for event in alert.events
                           if event.event_type == "iam_policy_changed"})
        from ..cloud_lab import ownership, recovery

        def decide() -> dict[str, Any]:
            return recovery.cleanup_decision(self.session, run, clients.cloudtrail, now=self.clock(),
                                             settle_seconds=aws.ownership_settle_seconds)
        context = AwsActionContext(clients=clients, account=row.account_id, authorization_id=str(row.id),
                                   sleep=self.aws_sleep or time.sleep, run_id=str(run.id),
                                   evidence=tuple(evidence),
                                   ledger=ownership.Ledger(self.session, run.id, actor=self.actor, by="response"),
                                   ownership=decide, now=self.clock)
        return ActionContext(target_name=cloud_constants.LAB_TARGET, registered=False, aws=context, **base)

    def _refuse_unverified_recovery(self, incident: Incident) -> None:
        from ..cloud_lab.recovery import blocking_reason, run_needing_recovery

        run = run_needing_recovery(self.session, incident.lab_id)
        if run is not None:
            raise ResponseRefused(409, "recovery_required",
                                  f"Run {run.id} blocks the AWS IAM lab: {blocking_reason(run)}; verify the "
                                  f"recovery with a successful cleanup of that run first.")

    def _refuse_conflicts(self, row: ResponseAction, incident: Incident) -> dict[str, Optional[str]]:
        """A strict action's approver must be someone other than its requester, the operator
        who started the run, and the admin who granted the experiment authorization."""
        from ..models import AuditLog, CloudExperimentAuthorization

        run = self.session.get(ScenarioRun, incident.run_id) if incident.run_id else None
        started = self.session.scalars(
            select(AuditLog).where(AuditLog.object_type == "scenario_run", AuditLog.object_id == str(run.id),
                                   AuditLog.action == "run.start")).first() if run else None
        authorization_id = (run.parameters or {}).get("authorization_id") if run else None
        granted = None
        if authorization_id:
            try:
                granted_row = self.session.get(CloudExperimentAuthorization, uuid.UUID(str(authorization_id)))
            except ValueError:
                granted_row = None
            granted = granted_row.granted_by if granted_row else None
        people = {"requested_by": row.requested_by, "run_started_by": started.actor if started else None,
                  "authorization_granted_by": granted}
        roles = {"requested_by": "requested this response", "run_started_by": "started the run",
                 "authorization_granted_by": "granted the experiment authorization"}
        conflicts = [roles[key] for key, who in people.items() if who and who == self.actor]
        if conflicts:
            raise ResponseRefused(403, "separation_of_duties",
                                  f"{self.actor} {' and '.join(conflicts)}, so another approver must approve "
                                  f"{row.action}; no override applies to it.")
        return people

    def _incident_iam_evidence(self, incident: Incident) -> None:
        """The incident's evidence must show the change being contained: a successful IAM
        policy change on the lab role, from CloudTrail."""
        from ..cloud_lab import constants as cloud_constants

        resource = f"iam-role:{cloud_constants.ROLE_NAME}"
        if not any(event.event_type == "iam_policy_changed" and event.resource == resource
                   and event.outcome == "success"
                   for alert in incident.alerts for event in alert.events):
            raise ResponseRefused(409, "no_iam_evidence",
                                  f"Incident {incident.id} has no successful IAM policy change on the lab role in "
                                  "its evidence.")

    def _external_client(self, lab: Lab, scenario: ScenarioDefinition, spec: ActionSpec, *, execution: bool):
        """A registered target's guarded client; for execution also its authorization and capability."""
        from ..connectors.capabilities import evaluate, find
        from ..connectors.registry import get_connector
        from ..targets.resolve import authorization_for, resolve_external
        from ..targets.service import default_client_factory

        if self.settings is None:
            raise ResponseRefused(409, "unknown_target",
                                  f"Lab '{lab.name}' belongs to a registered target; no settings to reach it.")
        resolved = resolve_external(self.session, lab, self.settings, self.client_factory or default_client_factory)
        if scenario.target != resolved.kind:
            raise ResponseRefused(409, "unknown_target",
                                  f"'{scenario.target}' is not the kind of target '{resolved.target.name}'.")
        if not execution:
            return resolved.client, resolved.target.name
        if not resolved.url_check.allowed:
            raise ResponseRefused(409, "target_url_refused", resolved.url_check.error)
        if authorization_for(resolved.target, scenario.id) is None:
            raise ResponseRefused(
                409, "not_authorized",
                f"Target '{resolved.target.name}' has no active authorization for '{scenario.id}'; "
                "authorize it again in Target Management before approving a response.")
        if lab.status != LabStatus.running.value:
            raise ResponseRefused(409, "lab_not_running", f"Target '{resolved.target.name}' is not verified; verify it first.")
        if not resolved.target.is_lab:
            raise ResponseRefused(409, "not_a_lab", f"Target '{resolved.target.name}' is not marked as a lab system.")
        check = find(evaluate(resolved.target, get_connector(resolved.target.kind), self.scenarios.list()),
                     spec.capability)
        if check is None or not check.supported:
            raise ResponseRefused(409, "capability_missing",
                                  f"Target '{resolved.target.name}' cannot carry out {spec.action}: "
                                  f"{check.reason if check else 'no connector supports it'}.")
        return resolved.client, resolved.target.name

    def _refuse_out_of_date(self, row: ResponseAction, scenario: ScenarioDefinition, spec: ActionSpec) -> None:
        """The action must still match its source: the scenario's response or the policy rule."""
        source = (row.impact or {}).get("source") or {"kind": "scenario"}
        incident = self.session.get(Incident, row.incident_id)
        try:
            if source.get("kind") == "policy":
                rule = next((r for r in self.policy.recommendations if r.id == source.get("rule_id")), None)
                expected = ((rule.action, self._action_parameters(get_spec(rule.action), dict(rule.parameters),
                                                                  scenario, incident)) if rule else None)
            else:
                expected = self._scenario_action(scenario, incident)
        except ResponseRefused:
            expected = None
        if expected != (row.action, dict(row.parameters)):
            raise ResponseRefused(409, "response_out_of_date",
                                  "The scenario's response section (or the policy rule) changed after this response "
                                  "was requested; request it again.")

    def _refuse_drift(self, row: ResponseAction, spec: ActionSpec, parameters: dict[str, Any],
                      ctx: ActionContext) -> None:
        adapter = get_adapter(spec.adapter)
        current = fingerprint(row.action, parameters, spec.adapter, adapter.resource_key(spec, parameters, ctx),
                              adapter.target_ref(spec, parameters, ctx))
        if row.impact_fingerprint and current != row.impact_fingerprint:
            raise ResponseRefused(409, "response_out_of_date",
                                  "What this response would act on changed since it was previewed; request it again.")

    def _refuse_out_of_order(self, row: ResponseAction) -> None:
        if row.plan is None:
            return
        for other in row.plan.actions:
            if other.sequence < row.sequence and other.status in OPEN:
                raise ResponseRefused(409, "earlier_action_pending",
                                      f"Action {other.sequence} ({other.action}) of this plan must finish first.")
        for dep in row.depends_on or []:
            other = self.session.get(ResponseAction, uuid.UUID(dep))
            if other is not None and row.stop_on_failure and other.status != ResponseStatus.verified.value:
                raise ResponseRefused(409, "dependency_not_met",
                                      f"Action {other.sequence} ({other.action}) is {other.status}, not verified.")

    def _refuse_over_limit(self, incident: Incident) -> None:
        since = self.clock() - timedelta(hours=1)
        executed = self.session.scalars(
            select(ResponseAttempt).join(ResponseAction, ResponseAttempt.action_id == ResponseAction.id)
            .where(ResponseAction.incident_id == incident.id, ResponseAttempt.kind == "execute",
                   ResponseAttempt.outcome == "succeeded")
        ).all()
        recent = [a for a in executed if (aware(a.started_at) or since) >= since]
        limit = self.policy.limits.max_executions_per_incident_per_hour
        if len(recent) >= limit:
            raise ResponseRefused(409, "execution_limit",
                                  f"Incident {incident.id} already had {len(recent)} response(s) executed in the last "
                                  f"hour (limit {limit}).")

    def _decide(self, row: ResponseAction, rule, reason: Optional[str], spec: Optional[ActionSpec] = None) -> str:
        """approved, or overridden for an admin's own request under separation of duties."""
        strict = spec is not None and spec.strict_separation
        if not ((rule.separation_of_duties or strict) and row.requested_by and row.requested_by == self.actor):
            return "approved"
        if self.role == Role.admin.value and self.policy.approval.admin_override and not strict:
            return "overridden"
        raise ResponseRefused(403, "separation_of_duties",
                              f"{self.actor} requested this response, so another approver must approve it"
                              + ("; no override applies to it." if strict else "."))

    def _acquire_lock(self, row: ResponseAction) -> None:
        if not row.resource_key:
            return
        lock = self.session.get(ResponseResourceLock, row.resource_key)
        if lock is not None and lock.action_id != row.id:
            holder = self.session.get(ResponseAction, lock.action_id)
            if holder is not None and holder.status in APPLIED_RESPONSE_STATUSES:
                raise ResponseRefused(409, "resource_busy",
                                      f"Response {holder.id} ({holder.action}, {holder.status}) is already in effect on "
                                      f"{row.resource_key}; roll it back or clean up first.")
            self.session.delete(lock)  # a stale lock of an action no longer applied
            self.session.flush()
        if lock is None or lock.action_id != row.id:
            self.session.add(ResponseResourceLock(resource_key=row.resource_key, action_id=row.id,
                                                  acquired_at=self.clock()))
            try:
                self.session.flush()
            except IntegrityError as exc:
                self.session.rollback()
                raise ResponseRefused(409, "resource_busy", f"{row.resource_key} is in use by another response.") from exc

    def _release_lock(self, row: ResponseAction) -> None:
        release_lock(self.session, row)

    # ======================================================================== helpers
    def _new_plan(self, incident: Incident) -> ResponsePlan:
        plan = ResponsePlan(incident_id=incident.id, created_by=self.actor, policy_version=self.policy.version,
                            risk_score_at_creation=incident.risk_score, risk_level_at_creation=incident.risk_level,
                            status=PlanStatus.draft.value)
        self.session.add(plan)
        self.session.flush()
        return plan

    def _new_action(self, plan: ResponsePlan, incident: Incident, spec: ActionSpec, parameters: dict[str, Any],
                    ctx: ActionContext, *, sequence: int, source: dict[str, Any],
                    recommendation: Optional[ResponseRecommendation] = None) -> ResponseAction:
        adapter = get_adapter(spec.adapter)
        row = ResponseAction(
            incident_id=incident.id, action=spec.action, parameters=parameters, plan=plan, sequence=sequence,
            adapter=spec.adapter, target_ref=adapter.target_ref(spec, parameters, ctx),
            resource_key=adapter.resource_key(spec, parameters, ctx), requested_by=self.actor,
            recommendation_id=recommendation.id if recommendation else None,
            idempotency_key=uuid.uuid4().hex, impact={"source": source},
            status=ResponseStatus.pending_approval.value, requested_at=self.clock(),
        )
        self.session.add(row)
        self.session.flush()
        return row

    def _submit_action(self, row: ResponseAction, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext,
                       scenario: ScenarioDefinition) -> None:
        """Generate the impact preview, bind it with a fingerprint, and wait for approval."""
        adapter = get_adapter(spec.adapter)
        rule = self.policy.approval_for(spec.disruptive)
        live = adapter.preview(spec, parameters, ctx)
        row.impact = {
            "source": (row.impact or {}).get("source"),
            "title": spec.title,
            "resource": live.get("resource"),
            "current_state": live.get("current_state"),
            "change": live.get("change"),
            "request": live.get("request"),
            "security_benefit": spec.benefit,
            "operational_impact": spec.side_effects,
            "reversible": spec.reversible,
            "rollback": (spec.rollback_summary or "Restores the state captured just before execution, then verifies it."
                         if spec.reversible else "Not reversible; cleanup or a lab reset restores the baseline."),
            "required_permissions": self._permissions_text(ctx, spec),
            "prerequisites": self._prerequisites_text(ctx, spec),
            "verification": spec.verification.check,
            "approval": {"approvals_required": rule.approvals_required,
                         "separation_of_duties": rule.separation_of_duties,
                         "expires_after_minutes": rule.expires_after_minutes},
            "disruptive": spec.disruptive,
        }
        row.impact_fingerprint = fingerprint(row.action, parameters, spec.adapter, row.resource_key, row.target_ref)
        row.status = ResponseStatus.pending_approval.value
        row.requested_at = self.clock()
        row.expires_at = row.requested_at + timedelta(minutes=rule.expires_after_minutes)

    @staticmethod
    def _permissions_text(ctx: ActionContext, spec: ActionSpec) -> str:
        if spec.action == "quarantine_iam_role":
            return ("The platform's cal-d4-responder role, which AWS lets attach or detach AWSDenyAll on the lab role "
                    "and nothing else; cal-d4-monitor for every read and probe.")
        if spec.action == "stop_container":
            return "The platform's Docker access, limited to the lab's labelled test container."
        if ctx.registered:
            return (f"The target's control token, an active experiment authorization, and the "
                    f"{spec.capability} capability.")
        return "The lab control token from .env."

    @staticmethod
    def _prerequisites_text(ctx: ActionContext, spec: ActionSpec) -> str:
        if spec.action == "quarantine_iam_role":
            return ("Live AWS operations on; the run finished; its experiment authorization active; STS reports "
                    "cal-d4-monitor in the authorized account and region; the lab role is the baseline plus "
                    "cal-d4-marker, with AWSDenyAll not yet attached.")
        if spec.action == "stop_container":
            return "The lab is running and the container is still the running test container named in the evidence."
        if spec.action == "suspend_test_account":
            return ("The lab (or registered target) is running and verified; the account is the one lab test account "
                    "named in the evidence, and no other response holds it.")
        return "The lab (or registered target) is running and verified; no other response holds this rate limit."

    def _skip_dependents(self, row: ResponseAction) -> None:
        if row.plan is None:
            return
        for other in row.plan.actions:
            if other.sequence > row.sequence and other.stop_on_failure and other.status in (
                    ResponseStatus.proposed.value, ResponseStatus.pending_approval.value):
                other.status = ResponseStatus.skipped.value
                self._audit(other, "response.skipped",
                            {"because": str(row.id), "because_status": row.status})

    def _refresh_plan(self, plan: Optional[ResponsePlan]) -> None:
        if plan is None:
            return
        self.session.flush()
        new = derive_plan_status([a.status for a in plan.actions], cancelled=plan.cancelled_by is not None)
        if new != plan.status:
            before = plan.status
            plan.status = new
            plan.updated_at = self.clock()
            if new in (PlanStatus.completed.value, PlanStatus.partially_completed.value, PlanStatus.failed.value):
                self._plan_audit(plan, "response.plan_finished", {"from": before, "status": new})

    def _refresh_risk(self, incident: Incident, scenario: ScenarioDefinition, trigger: str) -> None:
        from ..incidents.risk import refresh_risk

        threshold = scenario.detection.threshold if scenario.detection is not None else None
        refresh_risk(self.session, incident, threshold, trigger=trigger, actor=self.actor)

    def _fail(self, row: ResponseAction, result: dict[str, Any]) -> None:
        log.warning("response %s failed: %s", row.id, result.get("error") or "verification did not pass")
        row.status = ResponseStatus.failed.value
        row.verification_result = result
        self._release_lock(row)
        self._audit(row, "response.failed", result)
        self._skip_dependents(row)
        self._refresh_plan(row.plan)
        self.session.commit()

    def _rollback_failed(self, row: ResponseAction, result: dict[str, Any]) -> ResponseAction:
        row.status = ResponseStatus.rollback_failed.value
        row.rollback_result = {"verified": False, **result}
        self._audit(row, "response.rollback_failed", result)
        self._refresh_plan(row.plan)
        self.session.commit()
        return row

    def _start_attempt(self, row: ResponseAction, kind: str) -> ResponseAttempt:
        attempt = ResponseAttempt(kind=kind, actor=self.actor, started_at=self.clock())
        row.attempts.append(attempt)
        self.session.commit()
        return attempt

    def _finish_attempt(self, attempt: ResponseAttempt, outcome: str, result: dict[str, Any],
                        error: Optional[str] = None) -> None:
        attempt.finished_at = self.clock()
        attempt.outcome = outcome
        attempt.result = result
        attempt.error = error
        self.session.commit()

    def _pending(self, action_id: uuid.UUID) -> ResponseAction:
        row = self.get(action_id)
        self.session.refresh(row)
        self._expire_if_stale(row)
        if row.status == ResponseStatus.expired.value:
            raise ResponseRefused(409, "approval_expired",
                                  f"Response {row.id} waited longer than the policy allows; request it again.")
        if row.status != ResponseStatus.pending_approval.value:
            raise ResponseRefused(409, "response_not_pending",
                                  f"Response {row.id} is {row.status}; only a pending response can be decided.")
        return row

    def _expire_if_stale(self, row: ResponseAction) -> None:
        if (row.status == ResponseStatus.pending_approval.value and row.expires_at is not None
                and aware(row.expires_at) < self.clock()):
            row.status = ResponseStatus.expired.value
            audit.record(self.session, actor="system", action="response.approval_expired",
                         object_type="response_action", object_id=str(row.id),
                         detail={"incident_id": str(row.incident_id), "action": row.action,
                                 "expires_at": aware(row.expires_at).isoformat()})
            self._skip_dependents(row)
            self._refresh_plan(row.plan)
            self.session.commit()

    def _open_incident(self, incident_id: uuid.UUID) -> Incident:
        incident = self.session.get(Incident, incident_id)
        if incident is None:
            raise ResponseRefused(404, "incident_not_found", f"No incident with id {incident_id}.")
        if incident.status == IncidentStatus.closed.value:
            raise ResponseRefused(409, "incident_closed",
                                  f"Incident {incident.id} is closed; no new response can be requested.")
        return incident

    def _refuse_open_plan(self, incident: Incident) -> None:
        plan = self.session.scalars(
            select(ResponsePlan).where(ResponsePlan.incident_id == incident.id, ResponsePlan.status.in_(OPEN_PLANS))
        ).first()
        if plan is not None:
            raise ResponseRefused(409, "plan_already_open",
                                  f"Incident {incident.id} already has a response plan that is {plan.status}.")

    def _scenario_for(self, incident: Incident) -> ScenarioDefinition:
        run = self.session.get(ScenarioRun, incident.run_id) if incident.run_id else None
        if run is None:
            raise ResponseRefused(409, "no_scenario_run", f"Incident {incident.id} is not linked to a scenario run.")
        return self.scenarios.get(run.scenario_id)

    def _scenario_action(self, scenario: ScenarioDefinition, incident: Incident) -> tuple[str, dict[str, Any]]:
        """The scenario's own response: its action and checked parameters."""
        response = scenario.response
        if response is None:
            raise ResponseRefused(409, "no_response_defined", f"Scenario '{scenario.id}' defines no response action.")
        action = response.action.value if hasattr(response.action, "value") else str(response.action)
        spec = get_spec(action)
        # stop_container ignores the scenario's parameters: the container comes from the evidence.
        raw = {} if action == "stop_container" else dict(response.parameters)
        return action, self._action_parameters(spec, raw, scenario, incident)

    def _action_parameters(self, spec: ActionSpec, raw: dict[str, Any], scenario: ScenarioDefinition,
                           incident: Incident) -> dict[str, Any]:
        """Parameters checked by the catalog; for stop_container, the container named in the evidence;
        for suspend_test_account, the test account named in the evidence."""
        parameters = spec.validate_parameters(raw)
        if spec.action == "stop_container":
            if scenario.target not in self.container_targets:
                raise ResponseRefused(409, "unknown_target", f"'{scenario.target}' is not a container target.")
            return {"target": scenario.target, "container_id": self._incident_container(incident)}
        if spec.action == "suspend_test_account":
            return {"username": self._incident_account(incident)}
        if spec.action == "quarantine_iam_role":
            self._incident_iam_evidence(incident)
            return {}  # the role and the policy are fixed in code
        return parameters

    def _incident_account(self, incident: Incident) -> str:
        """The one lab test account the incident's evidence shows being refused while logged in.

        Only authorization_denied events carry an authenticated account (ShopCloud records the
        token's user on a 403); a name typed into a failed login is never used. The account must
        be one of the lab's test accounts.
        """
        names = sorted({event.username for alert in incident.alerts for event in alert.events
                        if event.username and event.event_type == "authorization_denied"})
        if not names:
            raise ResponseRefused(409, "no_account",
                                  f"Incident {incident.id} has no logged-in account refused in its evidence.")
        if len(names) > 1:
            raise ResponseRefused(409, "several_accounts",
                                  f"Incident {incident.id} names several accounts ({', '.join(names)}).")
        accounts = (getattr(self.settings, "lab_test_accounts", None) or DEFAULT_TEST_ACCOUNTS)
        if names[0] not in accounts:
            raise ResponseRefused(409, "not_a_test_account",
                                  f"'{names[0]}' is not a lab test account; only test accounts can be suspended.")
        return names[0]

    def _incident_container(self, incident: Incident) -> str:
        ids = sorted({event.container_id for alert in incident.alerts for event in alert.events if event.container_id})
        if not ids:
            raise ResponseRefused(409, "no_container", f"Incident {incident.id} has no container in its evidence.")
        if len(ids) > 1:
            raise ResponseRefused(409, "several_containers",
                                  f"Incident {incident.id} names several containers ({', '.join(ids)}).")
        return ids[0]

    @staticmethod
    def _username(scenario: ScenarioDefinition) -> str:
        username = scenario.execution.parameters.get("username")
        return username if isinstance(username, str) and username else "lab_user"

    def _has_role(self, role: Role) -> bool:
        try:
            return Role(self.role).rank >= role.rank
        except ValueError:
            return False

    def _audit(self, row: ResponseAction, action: str, detail: dict[str, Any]) -> None:
        audit.record(self.session, actor=self.actor, action=action, object_type="response_action",
                     object_id=str(row.id),
                     detail={"incident_id": str(row.incident_id), "action": row.action,
                             "plan_id": str(row.plan_id) if row.plan_id else None, **detail})

    def _plan_audit(self, plan: ResponsePlan, action: str, detail: dict[str, Any]) -> None:
        audit.record(self.session, actor=self.actor, action=action, object_type="response_plan",
                     object_id=str(plan.id), detail={"incident_id": str(plan.incident_id), **detail})


def release_lock(session: Session, row: ResponseAction) -> None:
    """Free the resource the action held (it is no longer in effect)."""
    if not row.resource_key:
        return
    lock = session.get(ResponseResourceLock, row.resource_key)
    if lock is not None and lock.action_id == row.id:
        session.delete(lock)


def recover_interrupted(session: Session) -> list[ResponseAction]:
    """At start-up: an attempt that never finished was interrupted (backend crash or restart).
    Its action is not assumed done or undone: it becomes inconclusive, to be verified again."""
    unfinished = list(session.scalars(select(ResponseAttempt).where(ResponseAttempt.finished_at.is_(None))))
    touched: list[ResponseAction] = []
    for attempt in unfinished:
        attempt.finished_at = utcnow()
        attempt.outcome = "interrupted"
        attempt.error = "the backend stopped before this attempt finished"
        action = session.get(ResponseAction, attempt.action_id)
        if action is not None and action.status in (ResponseStatus.approved.value, ResponseStatus.executed.value):
            action.status = ResponseStatus.inconclusive.value
            touched.append(action)
            audit.record(session, actor="system", action="response.verification_inconclusive",
                         object_type="response_action", object_id=str(action.id),
                         detail={"incident_id": str(action.incident_id), "action": action.action,
                                 "reason": f"interrupted during {attempt.kind}; verify it again"})
    # An approved action without any attempt (crash right after approval) did not run.
    for action in session.scalars(select(ResponseAction).where(ResponseAction.status == ResponseStatus.approved.value)):
        if not action.attempts:
            action.status = ResponseStatus.failed.value
            action.verification_result = {"stage": "execute", "passed": False,
                                          "error": "the backend stopped before executing it"}
            release_lock(session, action)
            touched.append(action)
            audit.record(session, actor="system", action="response.failed", object_type="response_action",
                         object_id=str(action.id),
                         detail={"incident_id": str(action.incident_id), "action": action.action,
                                 "stage": "execute", "error": "the backend stopped before executing it"})
    session.commit()
    return touched


def iter_applied(session: Session, lab_id: uuid.UUID, actions: Optional[Iterable[str]] = None) -> list[ResponseAction]:
    query = (select(ResponseAction).join(Incident, ResponseAction.incident_id == Incident.id)
             .where(Incident.lab_id == lab_id, ResponseAction.status.in_(APPLIED_RESPONSE_STATUSES)))
    if actions is not None:
        query = query.where(ResponseAction.action.in_(tuple(actions)))
    return list(session.scalars(query))
