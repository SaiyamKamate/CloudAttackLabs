"""The AWS IAM lab's experiment steps: identity check, pre-flight, the scenario handle,
and cleanup. Everything acts on the one fixed role through iam_lab.py's guarded calls.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Optional

from . import constants as c
from . import iam_lab, probes
from .aws import AwsAccessError, AwsClients, CallerIdentity, error_code, sanitized
from .iam_lab import LabRoleError

MONITOR_ROLE = "cal-d4-monitor"
OWNERSHIP_RECHECK_FAILED = "ownership_recheck_failed"  # a cleanup cause (cloud_lab/ownership.py, point 3)


def check_identity(identity: CallerIdentity) -> Optional[str]:
    """Why the identity is not the monitor role, or None. The account and region are
    compared with the authorization by CloudLabService.authorize_run."""
    if identity.role_name != MONITOR_ROLE:
        return f"AWS reports a role other than {MONITOR_ROLE}; check AWS_LAB_MONITOR_ROLE_ARN and the profile."
    if not identity.account or not identity.session_region:
        return "AWS did not report an account, or the session has no region."
    return None


def preflight(clients: AwsClients, account: str, *, sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Read-only: the lab role is exactly the baseline (policies, then probes)."""
    try:
        checks = iam_lab.preflight(clients.iam("monitor"), account)
    except (LabRoleError, AwsAccessError) as exc:
        return {"ok": False, "checks": [], "probes": None, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "checks": [], "probes": None, "error": str(sanitized(exc, "Reading the lab role"))}
    rows = [{"name": ch.name, "passed": ch.passed, "detail": ch.detail} for ch in checks]
    failed = [ch.detail for ch in checks if not ch.passed]
    if failed:
        return {"ok": False, "checks": rows, "probes": None, "error": " ".join(failed)}
    observed = probes.wait_for(clients.lab_role, probes.BASELINE, sleep=sleep)
    if not observed["matched"]:
        return {"ok": False, "checks": rows, "probes": observed,
                "error": f"The lab role's probes are not at the baseline: {observed['error']}."}
    return {"ok": True, "checks": rows, "probes": observed, "error": None}


class HandleClosed(Exception):
    """The run is over (finished, failed or timed out): the handle does nothing any more."""


class IamScenarioHandle:
    """What the IAM scenario's script is given: four fixed operations, nothing else.

    - write_marker(): put cal-d4-marker (fixed name and document) on the lab role, after
      re-checking the authorization (not revoked or expired) and the baseline; at most
      `attempts` times per run;
    - probe(): P1, P2, P3 once, as the lab role;
    - wait_for_marker_effect(): probes until P2 is allowed (within the retry budget);
    - close(): called by the engine when the run ends; every later call raises HandleClosed.
    It takes no role, policy name or document, and exposes no AWS client.
    """

    __slots__ = ("_ops", "_closed", "_lock", "_attempts_left", "target")

    def __init__(self, clients: AwsClients, account: str, *, attempts: int,
                 sleep: Callable[[float], None] = time.sleep,
                 authorized: Callable[[], Optional[str]] = lambda: None) -> None:
        self.target = f"{c.ROLE_PATH}{c.ROLE_NAME}"
        self._closed = False
        self._lock = threading.Lock()
        self._attempts_left = attempts

        def write() -> dict[str, Any]:
            refused = authorized()  # revoked or expired since the run started: write nothing
            if refused:
                return {"ok": False, "steps": [], "error": f"Not written: {refused}."}
            try:
                result = iam_lab.write_marker(clients.iam("scenario"), clients.iam("monitor"), account)
            except (LabRoleError, AwsAccessError) as exc:
                return {"ok": False, "steps": [], "error": str(exc)}
            except Exception as exc:
                return {"ok": False, "steps": [], "error": str(sanitized(exc, "Writing the marker"))}
            return {"ok": result.ok, "steps": result.steps, "error": result.error}

        def probe() -> dict[str, str]:
            try:
                return probes.run_probes(clients.lab_role())
            except AwsAccessError as exc:
                return {"P1": f"error:{exc.code}", "P2": f"error:{exc.code}", "P3": f"error:{exc.code}"}

        def wait() -> dict[str, Any]:
            return probes.wait_for(clients.lab_role, probes.MARKER, sleep=sleep)

        self._ops = {"write": write, "probe": probe, "wait": wait}

    def _call(self, op: str):
        with self._lock:
            if self._closed:
                raise HandleClosed("the run is over; the handle is closed")
            if op == "write":
                if self._attempts_left <= 0:
                    raise HandleClosed("no marker-write attempt left for this run")
                self._attempts_left -= 1
        return self._ops[op]()

    def write_marker(self) -> dict[str, Any]:
        return self._call("write")

    def probe(self) -> dict[str, str]:
        return self._call("probe")

    def wait_for_marker_effect(self) -> dict[str, Any]:
        return self._call("wait")

    def close(self) -> None:
        with self._lock:
            self._closed = True


# Stages after which a person must look before anything else happens to the role. The
# others (marker_not_removed, aws_error before any detach) are worth a plain retry.
MANUAL_STAGES = frozenset({
    iam_lab.CLEANUP_ROLE_MISSING, iam_lab.CLEANUP_BASELINE_MISMATCH, iam_lab.CLEANUP_PRE_STATE_UNKNOWN,
    iam_lab.CLEANUP_VERIFICATION_FAILED, iam_lab.CLEANUP_REQUARANTINED, iam_lab.CLEANUP_UNCERTAIN,
})


def recovery_steps(stage: str, cause: Optional[str], quarantined: Optional[bool], run_id: Any) -> list[str]:
    """What a person must do after a cleanup that needs one. Kept on the run, so the
    instructions travel with the evidence. Names no ARN or account."""
    verify = (f"When the role matches section 2 of docs/aws-iam-lab.md, an operator runs "
              f"POST /api/v1/runs/{run_id}/cleanup: only a 'restored' result there records the "
              "recovery as verified and allows new AWS IAM lab runs.")
    if cause == "ownership_ambiguous":
        return [
            "AWSDenyAll stays attached: CloudTrail does not show it to be the platform's alone (an attach "
            "or detach by someone else, or a platform write that cannot be matched). The platform never "
            "detaches it on a guess. The marker was removed and verified absent; the baseline was verified.",
            "In CloudTrail Event history (us-east-1), list AttachRolePolicy and DetachRolePolicy of AWSDenyAll "
            "on cal-d4-lab since this run's start, and ask whoever made the other calls whether their "
            "quarantine must stay. The platform's own calls are the aws.quarantine_write audit rows of this "
            "run (request ids).",
            "Only if nobody else needs it: detach AWSDenyAll by hand "
            "(the AWS-managed AWSDenyAll policy, as in docs/aws-iam-lab.md section 5c). "
            "Never touch cal-d4-baseline.",
            verify,
        ]
    if cause == OWNERSHIP_RECHECK_FAILED:
        return [
            "After the platform detached AWSDenyAll on an 'owned' verdict, CloudTrail later showed an "
            "AttachRolePolicy or DetachRolePolicy of AWSDenyAll on cal-d4-lab that is not the platform's (or a "
            "platform write missing from CloudTrail). The platform put AWSDenyAll back: see this run's cleanup "
            "stage (requarantined: verified; uncertain: not verified, check it now).",
            "In CloudTrail Event history (us-east-1), find the other calls (this run's cleanup.ownership.foreign) "
            "and ask whoever made them whether their quarantine must stay.",
            "Only if nobody else needs it: detach AWSDenyAll by hand (docs/aws-iam-lab.md section 5c). Never "
            "touch cal-d4-baseline.",
            verify,
        ]
    if cause == "ownership_pending":
        return [
            "AWSDenyAll stays attached for now: CloudTrail Event history may not yet show every call, so "
            "the platform cannot yet tell whether it is its own. Nothing else is needed.",
            f"Retry POST /api/v1/runs/{run_id}/cleanup later (after the time in this run's "
            "cleanup.ownership.retry_after).",
        ]
    if stage == iam_lab.CLEANUP_UNCERTAIN and quarantined is not True:
        return [
            "Treat the lab role as possibly over-permissive. No new AWS IAM lab run can start until "
            "recovery is verified.",
            "As an AWS administrator, compare cal-d4-lab with lab/aws-iam/: path, tag, boundary, "
            "cal-d4-baseline as its only attached policy, no inline policy.",
            "Find why the probes saw more than the policies allow (probe results are on this run). "
            "If the role must be contained meanwhile, attach AWSDenyAll by hand; the platform "
            "never does so on its own here.",
            "Never edit, detach or delete cal-d4-baseline to make the check pass; repair it only "
            "from the template if it is wrong.",
            verify,
        ]
    if stage in (iam_lab.CLEANUP_UNCERTAIN, iam_lab.CLEANUP_REQUARANTINED):
        return [
            "The role is (or may be) under AWSDenyAll; leave it attached while investigating.",
            f"Read this run's cleanup cause ({cause}) and audit row; compare cal-d4-lab with lab/aws-iam/.",
            "Fix only what is not the baseline (never cal-d4-baseline itself), then wait a few minutes "
            "for IAM propagation.",
            verify,
        ]
    return [
        f"Cleanup stopped at '{stage}'. Leave AWSDenyAll as it is; compare cal-d4-lab with lab/aws-iam/ "
        "and correct what differs, never cal-d4-baseline itself.",
        verify,
    ]


INDEPENDENT_QUARANTINE_STEPS = [
    "AWSDenyAll is attached to cal-d4-lab, but not by the platform (no platform write of it is "
    "recorded for this run, or a quarantine response was refused because it was already there). "
    "The platform left it exactly as it is.",
    "Whoever attached it decides when to remove it. Until it is removed, pre-flight refuses new "
    "AWS IAM lab runs (the role is not the baseline).",
]


def _outcome(ok: bool, stage: str, *, steps=(), error=None, state=None, probes_result=None,
             cause=None, requires_manual: Optional[bool] = None, independent: bool = False,
             lifted: Optional[bool] = False) -> dict[str, Any]:
    """`lifted`: this cleanup detached AWSDenyAll and the result stands (it was not put back)."""
    return {"ok": ok, "stage": stage, "cause": cause, "steps": list(steps), "error": error,
            "probes": probes_result, "independent_quarantine": independent, "lifted": lifted,
            "requires_manual": stage in MANUAL_STAGES if requires_manual is None else requires_manual,
            "quarantined": state.get("quarantined") if state else None,
            "baseline_ok": state.get("baseline_ok") if state else None}


def _probe_safely(clients: AwsClients, expected: dict[str, str], sleep) -> dict[str, Any]:
    try:
        return probes.wait_for(clients.lab_role, expected, sleep=sleep)
    except Exception as exc:  # a probe that cannot run proves nothing
        return {"matched": False, "probes": {}, "tries": 0, "error": str(sanitized(exc, "Probing the lab role"))}


def _fail_closed(clients: AwsClients, account: str, *, cause: str, error: str, steps: list[str],
                 sleep: Callable[[float], None], ledger=None) -> dict[str, Any]:
    """This cleanup lifted AWSDenyAll (or may have) and then could not verify the role.
    Put back exactly what it removed, then verify that independently:
    - the responder re-attaches AWSDenyAll (the only write; never the baseline);
    - the monitor role, not the responder, must read it as attached on consecutive reads;
    - the lab role's own probes must all be denied.
    Both proven -> `requarantined` (contained; a person investigates). Otherwise ->
    `uncertain`: nothing more is tried, and a person must intervene."""
    steps = list(steps)
    reason = f"{cause}: {error.rstrip('.')}"
    try:
        iam_lab.restore_quarantine(clients.iam("responder"), ledger)
        steps.append(f"re-attached {c.QUARANTINE_POLICY_NAME} (fail-closed)")
    except Exception as exc:
        # As with the detach, an error is not proof the attach did not happen: verify anyway.
        steps.append(f"re-attaching {c.QUARANTINE_POLICY_NAME} returned an error "
                     f"({error_code(exc) or type(exc).__name__}); verifying anyway")
    try:
        attached, state, read_error = iam_lab.wait_quarantine_attached(clients.iam("monitor"), account, sleep=sleep)
    except Exception as exc:
        attached, state, read_error = False, None, str(sanitized(exc, "Reading the lab role"))
    summary = state.summary() if state is not None else None
    contained = _probe_safely(clients, probes.QUARANTINED, sleep) if attached else None
    if attached and contained["matched"]:
        # Contained either way. Only a failed detach is fully explained (the role was
        # verified clean before it); any other cause needs a person before a retry.
        return _outcome(False, iam_lab.CLEANUP_REQUARANTINED, steps=steps, state=summary, probes_result=contained,
                        cause=cause, requires_manual=cause != iam_lab.CLEANUP_QUARANTINE_DETACH_FAILED,
                        error=f"{reason}. {c.QUARANTINE_POLICY_NAME} was re-attached and verified (monitor read "
                              "and probes all denied); the role is contained and must be investigated.")
    why = read_error if not attached else f"probes are not all denied: {contained['error']}"
    return _outcome(False, iam_lab.CLEANUP_UNCERTAIN, steps=steps, state=summary, probes_result=contained,
                    cause=cause,
                    error=f"{reason}. The role's state could not be established ({why}); "
                          "manual intervention is required.")


def reset_lab_role(clients: AwsClients, account: str, *, quarantine_preexisting: Optional[bool],
                   sleep: Callable[[float], None] = time.sleep, ledger=None,
                   keep_quarantine: bool = False) -> dict[str, Any]:
    """Cleanup: back to the baseline, as the responder role. Needs no authorization.

    `quarantine_preexisting` comes from the captured pre-response state: True never lets
    cleanup detach or attach AWSDenyAll; None (not captured) never lets it detach one.

    The marker's exact absence (ListRolePolicies and GetRolePolicy) is the proof that
    lifts the quarantine; probes are not, since AWSDenyAll denies them all anyway. After
    a lift, anything unverified (the final reads, an AWS error, the probes) fails closed:
    see `_fail_closed`. Without a lift nothing is attached: a new quarantine is a
    response, which needs a person. `keep_quarantine`: AWSDenyAll is not the platform's
    (cloud_lab.ownership), so it is left exactly as found. `ledger` records every AWSDenyAll
    write, so that its ownership can be established later. Returns `stage`, `cause`, `quarantined`, `baseline_ok`
    and `requires_manual`, so a partial cleanup says exactly what it left."""
    try:
        result = iam_lab.cleanup(clients.iam("responder"), account, quarantine_preexisting=quarantine_preexisting,
                                 sleep=sleep, ledger=ledger, keep_quarantine=keep_quarantine)
    except (LabRoleError, AwsAccessError) as exc:
        return _outcome(False, iam_lab.CLEANUP_AWS_ERROR, error=str(exc))  # nothing was detached
    except Exception as exc:
        return _outcome(False, iam_lab.CLEANUP_AWS_ERROR, error=str(sanitized(exc, "Cleaning up the lab role")))
    lifted = result.quarantine_lifted
    if not result.ok:
        if lifted is not False:
            return _fail_closed(clients, account, cause=result.stage, error=result.error or "cleanup failed",
                                steps=result.steps, sleep=sleep, ledger=ledger)
        return _outcome(False, result.stage or iam_lab.CLEANUP_AWS_ERROR, steps=result.steps,
                        error=result.error or "cleanup failed", state=result.state)
    # The policies were just verified (two reads): the probes must show the same thing.
    expected = probes.QUARANTINED if (result.state or {}).get("quarantined") else probes.BASELINE
    final = _probe_safely(clients, expected, sleep)
    if final["matched"]:
        return _outcome(True, iam_lab.CLEANUP_RESTORED, steps=result.steps, state=result.state, probes_result=final,
                        independent=result.independent_quarantine, lifted=bool(lifted))
    message = f"the policies are back at the baseline but {final['error']}"
    if lifted:
        return _fail_closed(clients, account, cause=iam_lab.CLEANUP_PROBES_MISMATCH, error=message,
                            steps=result.steps, sleep=sleep, ledger=ledger)
    # Nothing was lifted, so there is nothing to put back; the effective permissions are
    # not what the policies say, and nobody can tell why without looking.
    return _outcome(False, iam_lab.CLEANUP_UNCERTAIN, steps=result.steps, state=result.state, probes_result=final,
                    cause=iam_lab.CLEANUP_PROBES_MISMATCH,
                    error=f"{iam_lab.CLEANUP_PROBES_MISMATCH}: {message}. No quarantine was lifted, so none is "
                          "re-attached; manual intervention is required.")
