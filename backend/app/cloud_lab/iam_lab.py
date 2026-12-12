"""What CloudAttackLab does to the lab role: inspect, pre-flight, write the marker,
quarantine, roll back and clean up.

`iam` is anything with the boto3 IAM client's method names and response shapes
(a real client from connectors later; a fake in the tests). Nothing here creates a
client or reads credentials, so importing it never reaches AWS.

Every change goes through three guarded calls:
- `_put_marker`: the one inline policy, `cal-d4-marker`, with its fixed document;
- `_delete_marker`: deletes only `cal-d4-marker`;
- `_attach_quarantine` / `_detach_quarantine`: only the AWS-managed AWSDenyAll.
So the baseline (an attached customer-managed policy) and the boundary are never
written, detached or deleted. Results name policies, never ARNs or account ids, so
they are safe to store and export.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional

from . import constants as c
from . import policies as p


class LabRoleError(Exception):
    """The lab role is not in a state CloudAttackLab may act on, or a guarded call was refused."""


@dataclass(frozen=True)
class RoleState:
    exists: bool
    path_ok: bool = False
    tagged: bool = False
    boundary_name: Optional[str] = None
    boundary_ok: bool = False
    inline: tuple[str, ...] = ()
    attached: tuple[str, ...] = ()          # policy names, in IAM's order
    baseline_attached: bool = False
    baseline_ok: bool = False               # attached, at the expected ARN, with the expected document
    quarantined: bool = False
    marker_present: bool = False
    marker_ok: bool = False
    unexpected_attached: tuple[str, ...] = ()
    unexpected_inline: tuple[str, ...] = ()

    def summary(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Check:
    name: str
    passed: bool
    detail: str


@dataclass
class StepResult:
    ok: bool
    steps: list[str] = field(default_factory=list)
    state: Optional[dict[str, Any]] = None
    error: Optional[str] = None
    stage: Optional[str] = None             # cleanup only: where it stopped (CLEANUP_*)
    # cleanup only: did this cleanup detach AWSDenyAll? True, False, or None if a detach
    # was sent and its outcome is unknown (an error is not proof it did not happen).
    quarantine_lifted: Optional[bool] = False
    # keep_quarantine: an AWSDenyAll found attached that is not the platform's, left as it was
    independent_quarantine: bool = False


# --- reading ------------------------------------------------------------------------
def _all(response: dict[str, Any], key: str) -> list[Any]:
    if response.get("IsTruncated"):
        # The lab role has at most three policies; a truncated list is not the lab role.
        raise LabRoleError(f"IAM returned a truncated {key} list for the lab role; refusing to act on it.")
    return list(response.get(key, []))


def _document(raw: Any) -> dict[str, Any]:
    """boto3 decodes IAM policy documents to dicts; a URL-decoded string is accepted too."""
    if isinstance(raw, dict):
        return raw
    return json.loads(raw)


def _managed_document_hash(iam, arn: str) -> Optional[str]:
    policy = iam.get_policy(PolicyArn=arn)["Policy"]
    version = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])["PolicyVersion"]
    return p.document_hash(_document(version["Document"]))


def inspect_role(iam, account_id: str) -> RoleState:
    try:
        role = iam.get_role(RoleName=c.ROLE_NAME)["Role"]
    except Exception as exc:  # NoSuchEntity or no permission: either way, nothing to act on
        if _error_code(exc) == "NoSuchEntity":
            return RoleState(exists=False)
        raise
    boundary = (role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
    tags = _all(iam.list_role_tags(RoleName=c.ROLE_NAME), "Tags")
    inline = tuple(_all(iam.list_role_policies(RoleName=c.ROLE_NAME), "PolicyNames"))
    attached_rows = _all(iam.list_attached_role_policies(RoleName=c.ROLE_NAME), "AttachedPolicies")
    attached_arns = {row["PolicyArn"] for row in attached_rows}
    attached = tuple(row["PolicyName"] for row in attached_rows)

    boundary_ok = boundary == p.boundary_arn(account_id) and \
        _managed_document_hash(iam, boundary) == p.document_hash(p.boundary_document(account_id))
    baseline_attached = p.baseline_arn(account_id) in attached_arns
    baseline_ok = baseline_attached and \
        _managed_document_hash(iam, p.baseline_arn(account_id)) == p.document_hash(p.baseline_document(account_id))
    marker_present = c.MARKER_POLICY_NAME in inline
    marker_ok = marker_present and p.document_hash(_document(iam.get_role_policy(
        RoleName=c.ROLE_NAME, PolicyName=c.MARKER_POLICY_NAME)["PolicyDocument"])) == \
        p.document_hash(p.marker_document(account_id))
    allowed_attached = {p.baseline_arn(account_id), p.QUARANTINE_ARN}
    return RoleState(
        exists=True,
        path_ok=role.get("Path") == c.ROLE_PATH,
        tagged=any(t.get("Key") == c.LAB_TAG_KEY and t.get("Value") == c.LAB_TAG_VALUE for t in tags),
        boundary_name=boundary.rsplit("/", 1)[-1] if boundary else None,
        boundary_ok=boundary_ok,
        inline=inline,
        attached=attached,
        baseline_attached=baseline_attached,
        baseline_ok=baseline_ok,
        quarantined=p.QUARANTINE_ARN in attached_arns,
        marker_present=marker_present,
        marker_ok=marker_ok,
        unexpected_attached=tuple(r["PolicyName"] for r in attached_rows if r["PolicyArn"] not in allowed_attached),
        unexpected_inline=tuple(n for n in inline if n != c.MARKER_POLICY_NAME),
    )


def _error_code(exc: Exception) -> Optional[str]:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return (response.get("Error") or {}).get("Code")
    return None


# --- pre-flight -----------------------------------------------------------------------
def preflight(iam, account_id: str) -> list[Check]:
    """The role must be exactly the baseline: boundary, `cal-d4-baseline` the only attached
    policy (expected ARN and document), no inline policy at all, the lab tag. Probes are
    checked separately (they need the lab role's own credentials)."""
    return checks_of(inspect_role(iam, account_id))


def checks_of(state: RoleState) -> list[Check]:
    if not state.exists:
        return [Check("role_exists", False, f"The IAM role {c.ROLE_PATH}{c.ROLE_NAME} does not exist.")]
    return [
        Check("role_exists", True, "The lab role exists."),
        Check("role_path", state.path_ok, f"The role's path must be {c.ROLE_PATH}."),
        Check("lab_tag", state.tagged, f"The role must carry the tag {c.LAB_TAG_KEY}={c.LAB_TAG_VALUE}."),
        Check("boundary", state.boundary_ok,
              f"The permissions boundary must be {c.BOUNDARY_POLICY_NAME} with the expected document."),
        Check("baseline", state.baseline_ok,
              f"{c.BASELINE_POLICY_NAME} must be attached, at the expected ARN, with the expected document."),
        Check("only_baseline_attached", state.attached == (c.BASELINE_POLICY_NAME,) and state.baseline_attached,
              f"{c.BASELINE_POLICY_NAME} must be the only attached policy; found "
              f"{', '.join(state.attached) or 'none'}."),
        Check("no_inline_policies", state.inline == (),
              f"The role must have no inline policy; found {', '.join(state.inline) or 'none'}."),
    ]


def require_preflight(iam, account_id: str) -> RoleState:
    state = inspect_role(iam, account_id)
    failed = [check for check in checks_of(state) if not check.passed]
    if failed:
        raise LabRoleError("Pre-flight failed: " + " ".join(check.detail for check in failed))
    return state


# --- the guarded changes --------------------------------------------------------------
def _put_marker(iam, account_id: str) -> None:
    iam.put_role_policy(RoleName=c.ROLE_NAME, PolicyName=c.MARKER_POLICY_NAME,
                        PolicyDocument=json.dumps(p.marker_document(account_id)))


def _delete_marker(iam) -> None:
    iam.delete_role_policy(RoleName=c.ROLE_NAME, PolicyName=c.MARKER_POLICY_NAME)


def _attach_quarantine(iam, ledger=None) -> Any:
    """`ledger` (cloud_lab.ownership.Ledger) records the write and its AWS request id: every
    platform path passes one, since only recorded writes can ever be shown to be its own."""
    call = lambda: iam.attach_role_policy(RoleName=c.ROLE_NAME, PolicyArn=p.QUARANTINE_ARN)  # noqa: E731
    return ledger.write("attach", "cal-d4-responder", call) if ledger is not None else call()


def _detach_quarantine(iam, ledger=None) -> Any:
    call = lambda: iam.detach_role_policy(RoleName=c.ROLE_NAME, PolicyArn=p.QUARANTINE_ARN)  # noqa: E731
    return ledger.write("detach", "cal-d4-responder", call) if ledger is not None else call()


# --- scenario ------------------------------------------------------------------------
def write_marker(writer, reader, account_id: str) -> StepResult:
    """The scenario's one change. Takes no name or document: both are fixed.
    `writer` acts as the scenario role (it may only put the marker); `reader` as the
    monitor role checks the baseline before and after."""
    require_preflight(reader, account_id)
    _put_marker(writer, account_id)
    state = inspect_role(reader, account_id)
    ok = state.marker_ok and state.baseline_ok and state.attached == (c.BASELINE_POLICY_NAME,)
    return StepResult(ok=ok, steps=[f"put inline policy {c.MARKER_POLICY_NAME}"], state=state.summary(),
                      error=None if ok else "The marker or the baseline is not as expected after the write.")


# --- response: quarantine and rollback ---------------------------------------------------
def capture_pre_state(iam, account_id: str) -> dict[str, Any]:
    state = inspect_role(iam, account_id)
    if not state.exists:
        raise LabRoleError(f"The IAM role {c.ROLE_PATH}{c.ROLE_NAME} does not exist.")
    if not state.baseline_ok:
        raise LabRoleError(f"{c.BASELINE_POLICY_NAME} is not attached as expected; refusing to act.")
    if state.unexpected_attached or state.unexpected_inline:
        raise LabRoleError("The lab role has unexpected policies; refusing to act.")
    return {"quarantine_attached": state.quarantined, "marker_present": state.marker_present,
            "attached": list(state.attached), "inline": list(state.inline)}


# The quarantine is attached only by restore_quarantine (with the run's ledger), and lifted
# only by cleanup (marker first, ownership decided by the caller): there is no other
# attach, detach or "restore the captured state" path (the response adapter uses both).


# --- cleanup -----------------------------------------------------------------------
# Cleanup stages. Each failure stage leaves AWSDenyAll as it was: a cleanup never detaches
# the quarantine to make a run look successful.
CLEANUP_RESTORED = "restored"                        # done; the role is at its baseline
CLEANUP_ROLE_MISSING = "role_missing"                # nothing to act on
CLEANUP_MARKER_NOT_REMOVED = "marker_not_removed"    # the marker may still exist: quarantine kept
CLEANUP_BASELINE_MISMATCH = "baseline_mismatch"      # the role is not otherwise at its baseline: quarantine kept
CLEANUP_QUARANTINE_DETACH_FAILED = "quarantine_detach_failed"  # verified clean, but AWSDenyAll is still attached
CLEANUP_VERIFICATION_FAILED = "verification_failed"  # the final read does not match the expected policies
CLEANUP_PROBES_MISMATCH = "probes_mismatch"          # policies right, effective permissions not (yet) right
CLEANUP_AWS_ERROR = "aws_error"                      # an AWS call failed part-way
CLEANUP_PRE_STATE_UNKNOWN = "pre_state_unknown"      # AWSDenyAll attached, its origin not recorded: kept
# After this cleanup lifted the quarantine (or may have), something could not be verified:
CLEANUP_REQUARANTINED = "requarantined"   # AWSDenyAll re-attached and independently verified: contained
CLEANUP_UNCERTAIN = "uncertain"           # safety could not be established: manual intervention required

FINAL_STATE_READS = 2             # consecutive reads that must agree before the final state counts

MARKER_ABSENCE_READS = 2          # consecutive reads that must both show the marker gone
MARKER_ABSENCE_ATTEMPTS = 10      # IAM is eventually consistent: reads may lag a delete
MARKER_ABSENCE_INTERVAL_SECONDS = 3


def marker_absent(iam) -> bool:
    """Authoritative and exact: `ListRolePolicies` does not list `cal-d4-marker`, and
    `GetRolePolicy` for that exact name answers NoSuchEntity. (Probes cannot prove this
    while AWSDenyAll is attached: it denies them all anyway.)"""
    names = _all(iam.list_role_policies(RoleName=c.ROLE_NAME), "PolicyNames")
    if c.MARKER_POLICY_NAME in names:
        return False
    try:
        iam.get_role_policy(RoleName=c.ROLE_NAME, PolicyName=c.MARKER_POLICY_NAME)
    except Exception as exc:
        if _error_code(exc) == "NoSuchEntity":
            return True
        raise
    return False  # listed as absent but still readable: IAM has not caught up


def wait_marker_absent(iam, *, sleep: Callable[[float], None], attempts: int = MARKER_ABSENCE_ATTEMPTS,
                       interval: float = MARKER_ABSENCE_INTERVAL_SECONDS) -> bool:
    streak = 0
    for attempt in range(attempts):
        if attempt:
            sleep(interval)
        streak = streak + 1 if marker_absent(iam) else 0
        if streak >= MARKER_ABSENCE_READS:
            return True
    return False


def _clean_apart_from_quarantine(state: RoleState) -> list[str]:
    """What, besides AWSDenyAll, keeps the role from its baseline."""
    problems = []
    if not state.boundary_ok:
        problems.append(f"the permissions boundary is not {c.BOUNDARY_POLICY_NAME} with the expected document")
    if not state.baseline_ok:
        problems.append(f"{c.BASELINE_POLICY_NAME} is not attached with the expected document")
    if state.unexpected_attached:
        problems.append(f"unexpected attached policies: {', '.join(state.unexpected_attached)}")
    if state.inline:
        problems.append(f"inline policies remain: {', '.join(state.inline)}")
    return problems


def cleanup(
    iam, account_id: str, *, quarantine_preexisting: Optional[bool],
    sleep: Callable[[float], None] = lambda seconds: None,
    absence_attempts: int = MARKER_ABSENCE_ATTEMPTS,
    ledger=None, keep_quarantine: bool = False,
) -> StepResult:
    """Back to the baseline, needing no authorization. A state machine; every stop
    before the last step leaves AWSDenyAll exactly as it was:
    1. delete `cal-d4-marker` if listed;
    2. verify its exact absence (ListRolePolicies and GetRolePolicy, twice in a row,
       retried for IAM's eventual consistency) -> else `marker_not_removed`;
    3. verify the rest of the role is the baseline (boundary, baseline document, nothing
       else attached or inline) -> else `baseline_mismatch`;
    4. only then, and only if the captured pre-response state says the experiment attached
       it, detach AWSDenyAll (pre-state not recorded -> `pre_state_unknown`, kept)
       -> on error `quarantine_detach_failed`, with its outcome unknown;
    5. verify the policies, on two consecutive reads (IAM propagation) -> else
       `verification_failed`.
    `quarantine_lifted` says whether step 4 detached AWSDenyAll (None: maybe). Then the
    caller must fail closed (experiment.reset_lab_role) if anything is left unverified.
    The baseline is never detached, deleted or rewritten: if it is wrong, cleanup stops
    and the user repairs it."""
    steps: list[str] = []

    def stop(stage: str, error: str, state: Optional[RoleState] = None) -> StepResult:
        return StepResult(ok=False, steps=steps, stage=stage, error=error,
                          state=state.summary() if state is not None else None)

    state = inspect_role(iam, account_id)
    if not state.exists:
        return stop(CLEANUP_ROLE_MISSING, f"The IAM role {c.ROLE_PATH}{c.ROLE_NAME} does not exist.")
    if state.marker_present:
        _delete_marker(iam)
        steps.append(f"deleted inline policy {c.MARKER_POLICY_NAME}")
    if not wait_marker_absent(iam, sleep=sleep, attempts=absence_attempts):
        kept = "; the quarantine stays in place" if state.quarantined else ""
        return stop(CLEANUP_MARKER_NOT_REMOVED, f"{c.MARKER_POLICY_NAME} is still present{kept}.",
                    inspect_role(iam, account_id))
    steps.append(f"verified {c.MARKER_POLICY_NAME} is absent (ListRolePolicies, GetRolePolicy)")
    state = inspect_role(iam, account_id)
    problems = _clean_apart_from_quarantine(state)
    if problems:
        kept = "; the quarantine stays in place" if state.quarantined else ""
        return stop(CLEANUP_BASELINE_MISMATCH, "; ".join(problems) + kept, state)
    independent = False
    if keep_quarantine:
        # Not the platform's to touch: AWSDenyAll stays exactly as found (attached or not).
        independent, quarantine_preexisting = state.quarantined, state.quarantined
    if state.quarantined and quarantine_preexisting is None:
        # Without the captured pre-response state nobody can tell whether this AWSDenyAll
        # predates the experiment: it is never lifted on a guess.
        return stop(CLEANUP_PRE_STATE_UNKNOWN,
                    f"whether {c.QUARANTINE_POLICY_NAME} was attached before the experiment was not recorded; "
                    "it stays attached", state)
    lifted: Optional[bool] = False
    if state.quarantined and quarantine_preexisting is False:
        try:
            _detach_quarantine(iam, ledger)
            lifted = True
            steps.append(f"detached {c.QUARANTINE_POLICY_NAME}")
        except Exception as exc:
            # The request may still have been applied: treat its outcome as unknown.
            steps.append(f"detaching {c.QUARANTINE_POLICY_NAME} returned an error; outcome unknown")
            return StepResult(
                ok=False, steps=steps, stage=CLEANUP_QUARANTINE_DETACH_FAILED, quarantine_lifted=None,
                error=f"{c.MARKER_POLICY_NAME} is verified absent, but detaching {c.QUARANTINE_POLICY_NAME} "
                      f"failed ({_error_code(exc) or type(exc).__name__}); whether it was applied is unknown.")
    expected = {c.BASELINE_POLICY_NAME} | ({c.QUARANTINE_POLICY_NAME} if quarantine_preexisting else set())
    try:
        state, problems = _wait_final_state(iam, account_id, expected, sleep=sleep, attempts=absence_attempts)
    except Exception as exc:
        if not lifted:
            raise
        return StepResult(ok=False, steps=steps, stage=CLEANUP_VERIFICATION_FAILED, quarantine_lifted=lifted,
                          error=f"reading the role after the detach failed ({_error_code(exc) or type(exc).__name__})")
    if problems:
        return StepResult(ok=False, steps=steps, stage=CLEANUP_VERIFICATION_FAILED, quarantine_lifted=lifted,
                          error="; ".join(problems), state=state.summary())
    if independent:
        steps.append(f"left {c.QUARANTINE_POLICY_NAME} attached: it is not the platform's")
    return StepResult(ok=True, steps=steps, stage=CLEANUP_RESTORED, state=state.summary(), quarantine_lifted=lifted,
                      independent_quarantine=independent)


def _final_problems(state: RoleState, expected: set[str]) -> list[str]:
    problems = _clean_apart_from_quarantine(state)
    if set(state.attached) != expected:
        problems.append(f"attached policies are {', '.join(state.attached) or 'none'}")
    return problems


def _wait_final_state(iam, account_id: str, expected: set[str], *, sleep: Callable[[float], None],
                      attempts: int) -> tuple[RoleState, list[str]]:
    """The final policies, read until two consecutive reads match (IAM may still list a
    policy just detached). Returns the last read and what is wrong with it."""
    streak, state, problems = 0, None, []
    for attempt in range(attempts):
        if attempt:
            sleep(MARKER_ABSENCE_INTERVAL_SECONDS)
        state = inspect_role(iam, account_id)
        problems = _final_problems(state, expected)
        streak = 0 if problems else streak + 1
        if streak >= FINAL_STATE_READS:
            break
    return state, problems


# --- fail-closed re-quarantine ------------------------------------------------------------
def restore_quarantine(iam, ledger=None) -> Any:
    """Attach AWSDenyAll: the response's quarantine, or the fail-closed undo of the platform's
    own detach. The baseline and everything else are left alone."""
    return _attach_quarantine(iam, ledger)


def wait_quarantine_attached(reader, account_id: str, *, sleep: Callable[[float], None],
                             attempts: int = MARKER_ABSENCE_ATTEMPTS) -> tuple[bool, Optional[RoleState], Optional[str]]:
    """Independent check, as another principal than the one that attached it: AWSDenyAll
    listed by exact ARN on consecutive reads. A failed read never counts as success."""
    streak, state, error = 0, None, None
    for attempt in range(attempts):
        if attempt:
            sleep(MARKER_ABSENCE_INTERVAL_SECONDS)
        try:
            state = inspect_role(reader, account_id)
        except Exception as exc:
            streak, error = 0, f"reading the role failed ({_error_code(exc) or type(exc).__name__})"
            continue
        streak = streak + 1 if state.exists and state.quarantined else 0
        if streak >= FINAL_STATE_READS:
            return True, state, None
    return False, state, error or f"{c.QUARANTINE_POLICY_NAME} is not listed as attached"
