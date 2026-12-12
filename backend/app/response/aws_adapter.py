"""quarantine_iam_role: the D4 response, through the same adapter interface as every other.

Acts only on the fixed lab role (/cal-d4/cal-d4-lab) with the fixed AWS-managed
policy AWSDenyAll, as the fixed principals:
- cal-d4-monitor reads (capture, preview, verification) and assumes the lab role for
  the probes;
- cal-d4-responder attaches or detaches AWSDenyAll and deletes the marker (its IAM policy
  allows nothing else, enforced by AWS).
Nothing here takes a name, an ARN or a document from a request, a parameter or the
scenario file. `cal-d4-baseline` is never written.

Rules on top of the engine's lifecycle:
- execute() refuses if AWSDenyAll is already attached (it is not this response's), and
  records its AttachRolePolicy in the run's ledger (cloud_lab/ownership.py) with the AWS
  request id: a successful call alone never proves the attachment is the platform's;
- rollback() is the fixed cleanup state machine (experiment.reset_lab_role): it removes
  cal-d4-marker and proves it gone, verifies the baseline, and only then detaches
  AWSDenyAll, and only if the captured pre-state says it was not attached before AND
  CloudTrail establishes that the platform owns it. So a rollback can never give the
  marker's permission back. Ownership is decided ONCE, in check_rollback, before anything is
  recorded or changed, and that same decision is used by rollback(): unless it is `owned`
  (or AWSDenyAll predates the response), the rollback is refused with nothing changed, the
  marker included (pending: retry later; ambiguous or unknown: a person decides, and cleanup
  removes the marker). A detach on `owned` schedules the run's ownership re-check
  (cloud_lab/recovery.py). Anything unverified after a detach fails closed;
- every outcome holds role and policy names, booleans, request ids and allow/deny/error
  codes only, never an account id or an ARN.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from ..cloud_lab import constants as c
from ..cloud_lab import experiment, iam_lab, ownership, probes
from ..cloud_lab.aws import AwsAccessError, AwsClients, error_code, sanitized
from ..cloud_lab.iam_lab import LabRoleError
from ..cloud_lab.recovery import OWNERSHIP_AMBIGUOUS, OWNERSHIP_PENDING
from .adapters import FAILED, INCONCLUSIVE, PASSED, ActionContext, Outcome, ResponseAdapter
from .errors import ResponseRefused

ROLE = f"{c.ROLE_PATH}{c.ROLE_NAME}"
CHECK = "lab_role_quarantined"


@dataclass
class AwsActionContext:
    """What the D4 adapter may use: AWS access as the platform roles, the run's account
    (never shown), the run's authorization id (bound into the approval fingerprint), the
    run's write ledger and its ownership decision (cloud_lab.recovery.cleanup_decision)."""

    clients: AwsClients
    account: str
    authorization_id: str
    sleep: Callable[[float], None]
    run_id: str = ""
    evidence: tuple[str, ...] = ()   # the incident's iam_policy_changed event ids (platform ids, not AWS ones)
    ledger: Optional[ownership.Ledger] = None
    ownership: Optional[Callable[[], dict[str, Any]]] = None
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    # The one ownership decision of a rollback, taken by check_rollback (see the module doc).
    decision: Optional[dict[str, Any]] = None


class RollbackFailed(RuntimeError):
    """A rollback that did not reach the restored state; `result` says where it stopped."""

    def __init__(self, message: str, result: dict[str, Any]) -> None:
        super().__init__(message)
        self.result = result


def _what(exc: BaseException) -> str:
    if isinstance(exc, (AwsAccessError, LabRoleError)):
        return str(exc)
    return str(sanitized(exc, "An AWS IAM call"))


def _state_text(state: iam_lab.RoleState) -> str:
    return (f"attached: {', '.join(state.attached) or 'none'}; inline: {', '.join(state.inline) or 'none'}; "
            f"AWSDenyAll {'attached' if state.quarantined else 'not attached'}")


def _observed(state: Optional[iam_lab.RoleState]) -> Optional[dict[str, Any]]:
    if state is None:
        return None
    return {"awsdenyall_attached": state.quarantined, "marker_present": state.marker_present,
            "baseline_ok": state.baseline_ok, "attached": list(state.attached), "inline": list(state.inline)}


class AwsIamQuarantineAdapter(ResponseAdapter):
    kind = "aws_iam_quarantine"
    actions = ("quarantine_iam_role",)

    # --- what the approval is bound to ----------------------------------------------------
    def resource_key(self, spec, parameters, ctx):
        return f"aws-iam:{ROLE}:quarantine"

    def target_ref(self, spec, parameters, ctx):
        aws = self._aws(ctx)
        return {"lab_id": ctx.lab_id, "lab": ctx.lab_name, "role": ROLE, "policy": c.QUARANTINE_POLICY_NAME,
                "principal": "cal-d4-responder", "account": c.mask_account(aws.account),
                "authorization_id": aws.authorization_id, "run_id": aws.run_id, "evidence": list(aws.evidence)}

    @staticmethod
    def _aws(ctx: ActionContext) -> AwsActionContext:
        if ctx.aws is None:
            raise ResponseRefused(409, "aws_unavailable", "quarantine_iam_role needs AWS access for the AWS IAM lab.")
        return ctx.aws

    def _read(self, ctx: ActionContext) -> iam_lab.RoleState:
        aws = self._aws(ctx)
        try:
            return iam_lab.inspect_role(aws.clients.iam("monitor"), aws.account)
        except Exception as exc:
            raise ResponseRefused(409, "aws_unavailable", f"Reading the lab role failed: {_what(exc)}") from None

    # --- before approval ------------------------------------------------------------------
    def validate(self, spec, parameters, ctx):
        state = self._read(ctx)
        if not state.exists:
            raise ResponseRefused(409, "lab_role_missing", f"The IAM role {ROLE} does not exist.")
        if state.quarantined:
            raise ResponseRefused(409, "already_quarantined",
                                  f"{c.QUARANTINE_POLICY_NAME} is already attached to {ROLE}; it is not this "
                                  "response's to add or to remove.")
        if not state.marker_present:
            raise ResponseRefused(409, "nothing_to_contain",
                                  f"{c.MARKER_POLICY_NAME} is not on {ROLE} (cleanup may have removed it); "
                                  "there is nothing to contain.")
        if not state.baseline_ok or state.unexpected_attached or state.unexpected_inline:
            raise ResponseRefused(409, "lab_role_not_as_expected",
                                  f"{ROLE} is not the baseline plus {c.MARKER_POLICY_NAME} ({_state_text(state)}); "
                                  "nothing is changed.")

    def capture_state(self, spec, parameters, ctx):
        aws = self._aws(ctx)
        pre = iam_lab.capture_pre_state(aws.clients.iam("monitor"), aws.account)
        observed = probes.wait_for(aws.clients.lab_role, probes.MARKER, attempts=1, sleep=aws.sleep)
        return {**pre, "probes": observed["probes"], "read_as": "cal-d4-monitor",
                "captured_at": aws.now().isoformat()}

    def preview(self, spec, parameters, ctx):
        aws = self._aws(ctx)
        try:
            state = self._read(ctx)
            current, now = state.summary(), _state_text(state)
        except ResponseRefused as exc:
            current, now = None, f"could not be read now ({exc.detail})"
        return {
            "resource": f"IAM role {ROLE} in the authorized sandbox account {c.mask_account(aws.account)}",
            "current_state": now,
            "change": f"attach the AWS-managed policy {c.QUARANTINE_POLICY_NAME} (an explicit deny of every action) "
                      f"to {ROLE}; {c.BASELINE_POLICY_NAME} and {c.MARKER_POLICY_NAME} are left as they are",
            "request": "iam:AttachRolePolicy as cal-d4-responder",
            "current": current,
        }

    # --- execute and verify ---------------------------------------------------------------
    def execute(self, spec, parameters, ctx):
        aws = self._aws(ctx)
        state = self._read(ctx)
        read_at = aws.now()
        if state.quarantined:
            # Attached since the approval: never this response's to own.
            raise ResponseRefused(409, "already_quarantined",
                                  f"{c.QUARANTINE_POLICY_NAME} was attached by someone else in the meantime; "
                                  "nothing was changed.")
        try:
            answer = iam_lab.restore_quarantine(aws.clients.iam("responder"), aws.ledger)
        except Exception as exc:
            raise RuntimeError(f"AttachRolePolicy failed ({error_code(exc) or type(exc).__name__}); whether it "
                               "was applied is unknown, so its ownership cannot be established; cleanup will "
                               "verify the role") from None
        return {"request": "iam:AttachRolePolicy", "principal": "cal-d4-responder", "role": ROLE,
                "policy": c.QUARANTINE_POLICY_NAME, "request_id": ownership.request_id_of(answer),
                "read_before_at": read_at.isoformat(),
                "ownership": "recorded, not yet established: CloudTrail decides (docs/aws-iam-lab.md 5c)"}

    def verify(self, spec, parameters, ctx):
        """The role as it is now, as the monitor: AWSDenyAll listed on consecutive reads and
        the lab role's probes all denied. `checked_at` says when; a later re-check (POST
        /responses/{id}/reverify) replaces the status with what is true then."""
        aws = self._aws(ctx)
        detail: dict[str, Any] = {"check": CHECK, "passed": False, "read_as": "cal-d4-monitor",
                                  "checked_at": aws.now().isoformat()}
        try:
            attached, state, read_error = iam_lab.wait_quarantine_attached(
                aws.clients.iam("monitor"), aws.account, sleep=aws.sleep)
        except Exception as exc:
            return Outcome(INCONCLUSIVE, {**detail, "error": _what(exc)})
        detail["monitor_read"] = {"attached": attached, "state": state.summary() if state else None,
                                  "error": read_error}
        detail["observed"] = _observed(state)
        if not attached:
            return Outcome(INCONCLUSIVE if state is None else FAILED,
                           {**detail, "error": read_error or f"{c.QUARANTINE_POLICY_NAME} is not attached"})
        contained = probes.wait_for(aws.clients.lab_role, probes.QUARANTINED, sleep=aws.sleep)
        detail["probes"] = {"expected": probes.QUARANTINED, "observed": contained["probes"],
                            "tries": contained["tries"], "error": contained["error"]}
        if contained["matched"]:
            return Outcome(PASSED, {**detail, "passed": True})
        unknown = not contained["probes"] or any(v.startswith("error") for v in contained["probes"].values())
        return Outcome(INCONCLUSIVE if unknown else FAILED, {**detail, "error": contained["error"]})

    # --- rollback ---------------------------------------------------------------------------
    @staticmethod
    def _pre(pre_state: Optional[dict[str, Any]]) -> bool:
        before = (pre_state or {}).get("quarantine_attached")
        if not isinstance(before, bool):
            raise ResponseRefused(409, "rollback_state_unknown",
                                  "Whether AWSDenyAll was attached before the response was not captured; it is "
                                  "never detached on a guess. Use cleanup.")
        return before

    def check_rollback(self, spec, parameters, pre_state, ctx):
        """Before anything is recorded or changed: decide ownership once (kept on the context
        for rollback()), and refuse unless it allows the rollback."""
        aws = self._aws(ctx)
        aws.decision = self._allowed(self._decide(pre_state, ctx))

    @staticmethod
    def _allowed(decision: dict[str, Any]) -> dict[str, Any]:
        """A rollback proceeds only on `owned` (or an AWSDenyAll that predates the response)."""
        if decision["preexisting"] is True or (decision["preexisting"] is False and not decision["keep"]
                                               and not decision["cause"]):
            return decision
        verdict = decision.get("ownership") or {}
        if decision["cause"] == OWNERSHIP_PENDING:
            raise ResponseRefused(409, "ownership_pending",
                                  f"Whether AWSDenyAll is the platform's cannot be established yet: "
                                  f"{verdict.get('reason') or decision['basis']}. Nothing was changed; retry later.")
        raise ResponseRefused(409, "ownership_not_established",
                              f"AWSDenyAll is not established as this response's ({decision['basis']}). Nothing was "
                              "changed, the marker included; a person decides, and the run's cleanup removes "
                              "the marker while AWSDenyAll stays.")

    def _decide(self, pre_state, ctx: ActionContext) -> dict[str, Any]:
        if self._pre(pre_state):
            return {"preexisting": True, "keep": False, "cause": None, "ownership": None,
                    "basis": "AWSDenyAll was attached before the response: it stays"}
        aws = self._aws(ctx)
        if aws.ownership is None:
            return {"preexisting": None, "keep": False, "cause": OWNERSHIP_AMBIGUOUS, "ownership": None,
                    "basis": "no ownership check is available"}
        return aws.ownership()

    def rollback(self, spec, parameters, pre_state, ctx):
        aws = self._aws(ctx)
        # The decision check_rollback took; decided (and checked) here only if it was not called.
        decision = aws.decision if aws.decision is not None else self._allowed(self._decide(pre_state, ctx))
        result = experiment.reset_lab_role(
            aws.clients, aws.account, sleep=aws.sleep, quarantine_preexisting=decision["preexisting"],
            keep_quarantine=decision["keep"], ledger=aws.ledger)
        verdict = decision.get("ownership") or {}
        summary = {"stage": result["stage"], "cause": result["cause"], "requires_manual": result["requires_manual"],
                   "quarantined": result["quarantined"], "baseline_ok": result["baseline_ok"],
                   "steps": result["steps"], "probes": (result.get("probes") or {}).get("probes"),
                   "ownership": {"verdict": verdict.get("verdict"), "basis": decision["basis"],
                                 "foreign": verdict.get("foreign"), "missing": verdict.get("missing"),
                                 "unidentified": verdict.get("unidentified")}}
        if result["stage"] == iam_lab.CLEANUP_PRE_STATE_UNKNOWN and decision["cause"]:
            summary.update(cause=decision["cause"], requires_manual=decision["cause"] == OWNERSHIP_AMBIGUOUS)
        if not result["ok"]:
            # A rollback that stops anywhere (marker not proven gone, baseline wrong, ownership
            # ambiguous, a failed verification) has kept or restored AWSDenyAll: a person decides.
            summary["requires_manual"] = summary["cause"] != OWNERSHIP_PENDING
            summary["recovery"] = experiment.recovery_steps(summary["stage"], summary["cause"],
                                                            summary["quarantined"], aws.run_id)
            why = (f"{summary['cause']}: {decision['basis']}" if summary["cause"] in
                   (OWNERSHIP_AMBIGUOUS, OWNERSHIP_PENDING) else result["error"])
            raise RollbackFailed(f"rollback stopped at '{result['stage']}': {why}. AWSDenyAll is "
                                 f"{'attached' if result['quarantined'] else 'not confirmed attached'}"
                                 f"{'; manual intervention required' if summary['requires_manual'] else ''}.",
                                 summary)
        return {"request": "cleanup state machine as cal-d4-responder", **summary,
                "kept": c.QUARANTINE_POLICY_NAME if result["quarantined"] else None,
                "lifted": bool(result.get("lifted"))}

    def verify_rollback(self, spec, parameters, pre_state, ctx):
        """An independent check after the rollback: the role is the baseline (no marker), with
        AWSDenyAll exactly as before the response, on two consecutive monitor reads, and the
        probes agree (BASELINE, or all denied if AWSDenyAll stays)."""
        aws = self._aws(ctx)
        before = self._pre(pre_state)
        expected = {c.BASELINE_POLICY_NAME} | ({c.QUARANTINE_POLICY_NAME} if before else set())
        detail: dict[str, Any] = {"check": "quarantine_rolled_back", "read_as": "cal-d4-monitor",
                                  "checked_at": aws.now().isoformat(),
                                  "expected": {"attached": sorted(expected), "inline": [],
                                               "quarantine_attached": before}}
        streak, state, error = 0, None, None
        for attempt in range(iam_lab.MARKER_ABSENCE_ATTEMPTS):
            if attempt:
                aws.sleep(iam_lab.MARKER_ABSENCE_INTERVAL_SECONDS)
            try:
                state = iam_lab.inspect_role(aws.clients.iam("monitor"), aws.account)
            except Exception as exc:
                streak, error = 0, _what(exc)
                continue
            same = (state.exists and state.baseline_ok and not state.inline and not state.marker_present
                    and set(state.attached) == expected)
            streak = streak + 1 if same else 0
            if streak >= iam_lab.FINAL_STATE_READS:
                break
        detail["observed"] = _observed(state)
        if streak >= iam_lab.FINAL_STATE_READS:
            want = probes.QUARANTINED if before else probes.BASELINE
            observed = probes.wait_for(aws.clients.lab_role, want, sleep=aws.sleep)
            detail["probes"] = {"expected": want, "observed": observed["probes"], "tries": observed["tries"],
                                "error": observed["error"]}
            if observed["matched"]:
                return Outcome(PASSED, {**detail, "passed": True})
            problem = f"probes do not match the restored state: {observed['error']}"
        else:
            problem = error or "the role does not match the baseline the rollback should have left"
        detail["error"] = problem
        if before:
            return Outcome(FAILED, detail)  # nothing was detached: nothing to put back
        # This rollback lifted AWSDenyAll and the result cannot be verified: fail closed.
        detail["fail_closed"] = experiment._fail_closed(
            aws.clients, aws.account, cause="rollback_verification_failed", error=problem, steps=[],
            sleep=aws.sleep, ledger=aws.ledger)
        return Outcome(FAILED, detail)
