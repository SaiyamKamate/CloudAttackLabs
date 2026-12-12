"""The action catalog: every response action CloudAttackLab can carry out, in code.

Each entry says which adapter carries it out, the target capability it needs,
whether it is disruptive and reversible, how its parameters are bounded, how it
is verified, and what to tell a person before they approve it. Parameters only
ever come from a scenario's `response` section or a policy rule, checked here;
never from a request body.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from ..response_manager.verification import EXTRA_ATTEMPTS  # verification sends max_attempts + 2 logins
from ..schemas.scenario import MAX_ATTEMPTS
from .errors import ResponseRefused


@dataclass(frozen=True)
class VerificationPolicy:
    check: str
    attempts: int = 1             # how many times to check before giving up
    interval_seconds: float = 0   # wait between attempts


@dataclass(frozen=True)
class ActionSpec:
    action: str
    adapter: str
    title: str
    disruptive: bool       # can block legitimate users or stop a workload
    reversible: bool       # the adapter can roll it back and verify the restored state
    benefit: str
    side_effects: str
    verification: VerificationPolicy
    validate_parameters: Callable[[dict[str, Any]], dict[str, Any]]
    # Separation of duties with no admin override, and the approver must also be someone
    # other than the run's starter and the experiment's granting admin.
    strict_separation: bool = False
    # Never execute without the captured pre-response state (rollback and cleanup need it).
    requires_pre_state: bool = False
    # What a rollback does, shown to the approver; None: the generic "restores the captured state".
    rollback_summary: Optional[str] = None

    @property
    def capability(self) -> str:
        return f"response:{self.action}"


def _rate_limit_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    max_attempts = parameters.get("max_attempts")
    window_seconds = parameters.get("window_seconds")
    highest = MAX_ATTEMPTS - EXTRA_ATTEMPTS
    if not (type(max_attempts) is int and 1 <= max_attempts <= highest
            and type(window_seconds) is int and 1 <= window_seconds <= 3600):
        raise ResponseRefused(
            409, "invalid_response_parameters",
            f"temporary_rate_limit needs whole-number max_attempts (1-{highest}) and window_seconds (1-3600).",
        )
    unknown = sorted(set(parameters) - {"max_attempts", "window_seconds"})
    if unknown:
        raise ResponseRefused(409, "invalid_response_parameters",
                              f"temporary_rate_limit does not take: {', '.join(unknown)}.")
    return {"max_attempts": max_attempts, "window_seconds": window_seconds}


def _no_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    # stop_container's container comes from the incident's evidence, never from parameters.
    if parameters:
        raise ResponseRefused(409, "invalid_response_parameters",
                              "stop_container takes no parameters; the container comes from the incident's evidence.")
    return {}


def _no_account_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    # suspend_test_account's account comes from the incident's evidence, never from parameters.
    if parameters:
        raise ResponseRefused(409, "invalid_response_parameters",
                              "suspend_test_account takes no parameters; the account comes from the incident's "
                              "evidence.")
    return {}


def _no_iam_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    # The role, the policy and the principal are fixed in code (app/cloud_lab/).
    if parameters:
        raise ResponseRefused(409, "invalid_response_parameters",
                              "quarantine_iam_role takes no parameters; the role and the policy are fixed.")
    return {}


CATALOG: dict[str, ActionSpec] = {
    "temporary_rate_limit": ActionSpec(
        action="temporary_rate_limit",
        adapter="shopcloud_rate_limit",
        title="Temporary login rate limit",
        disruptive=True,
        reversible=True,
        benefit="Logins beyond the limit in the window are refused with 429, which slows password guessing.",
        side_effects=(
            "Every client of this ShopCloud is limited, including legitimate users: in the lab every request "
            "arrives from the same gateway address. Verification sends max_attempts + 2 wrong logins for the "
            "scenario's test account."
        ),
        verification=VerificationPolicy(check="login_returns_429"),
        validate_parameters=_rate_limit_parameters,
    ),
    "suspend_test_account": ActionSpec(
        action="suspend_test_account",
        adapter="shopcloud_account",
        title="Suspend the probing test account",
        disruptive=True,
        reversible=True,
        benefit="The test account named in the incident's evidence can no longer log in, and every session it "
                "holds is revoked, so its requests for resources it may not read stop.",
        side_effects=(
            "Anyone using that lab test account is logged out and refused until the account is enabled again "
            "(rollback) or the target is reset (cleanup or lab reset). Verification sends one deliberately wrong "
            "login for the account, which must be refused as suspended."
        ),
        verification=VerificationPolicy(check="login_refused_account_disabled"),
        validate_parameters=_no_account_parameters,
    ),
    "stop_container": ActionSpec(
        action="stop_container",
        adapter="docker_test_container",
        title="Stop the test container",
        disruptive=True,
        reversible=True,
        benefit="The container named in the incident's evidence stops, so the suspicious process stops with it.",
        side_effects="The lab's test container is unavailable until it is started again (rollback) or recreated "
                     "(cleanup or lab reset).",
        verification=VerificationPolicy(check="container_not_running", attempts=3, interval_seconds=1.0),
        validate_parameters=_no_parameters,
    ),
    "quarantine_iam_role": ActionSpec(
        action="quarantine_iam_role",
        adapter="aws_iam_quarantine",
        title="Quarantine the AWS IAM lab role",
        disruptive=True,
        reversible=True,
        benefit="The AWS-managed AWSDenyAll policy is attached to the lab role /cal-d4/cal-d4-lab: an explicit deny "
                "of every action, so whatever the unauthorized cal-d4-marker policy granted can no longer be used.",
        side_effects=(
            "The lab role can do nothing at all while AWSDenyAll is attached. cal-d4-marker stays as evidence "
            "until a rollback or cleanup removes it. AWSDenyAll is lifted only by a rollback or cleanup, and only "
            "once CloudTrail shows it is the platform's own (at least AWS_OWNERSHIP_SETTLE_SECONDS after the "
            "attach, 15 minutes by default); until then, or if that cannot be established, it stays attached. "
            "Verification reads the role as cal-d4-monitor and runs the three fixed probes as the lab role."
        ),
        rollback_summary=(
            "Does not restore the captured state (it contains cal-d4-marker). Needs the authorization still active "
            "and CloudTrail to establish that the platform attached AWSDenyAll: if ownership is pending, ambiguous "
            "or unknown it is refused with nothing changed (use the run's cleanup). Otherwise it removes "
            "cal-d4-marker and proves it absent first, verifies cal-d4-baseline is unchanged, and only then detaches "
            "AWSDenyAll (if it was not attached before the response); anything unverified after that fails closed. "
            "Ends at the baseline (probe P2 denied); an ownership re-check follows one settle period later."
        ),
        verification=VerificationPolicy(check="lab_role_quarantined"),
        validate_parameters=_no_iam_parameters,
        strict_separation=True,
        requires_pre_state=True,
    ),
}


# Actions whose target comes from the incident's evidence, never from parameters: their
# stored parameters are derived values, so they are derived again rather than re-validated.
EVIDENCE_BOUND = frozenset({"stop_container", "suspend_test_account", "quarantine_iam_role"})


def get_spec(action: str) -> ActionSpec:
    spec = CATALOG.get(action)
    if spec is None:
        raise ResponseRefused(409, "action_not_supported", f"Response action '{action}' is not implemented.")
    return spec
