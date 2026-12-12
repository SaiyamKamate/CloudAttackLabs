"""The three fixed probes, made as the lab role itself.

P1  iam:GetRole on the lab role           (granted by the baseline)
P2  iam:ListRolePolicies on the lab role  (granted only by the marker)
P3  s3:ListBuckets                        (granted by the marker but outside the boundary: always denied)

A probe's result is "allow", "deny" or "error:<AWS error code>"; nothing else from the
answer is kept. IAM changes take a few seconds to apply, so `wait_for` repeats the
probes up to PROBE_ATTEMPTS times, PROBE_INTERVAL_SECONDS apart, and otherwise reports
`matched: false` (inconclusive), never a guess.
"""
from __future__ import annotations

import time
from typing import Any, Callable

from . import constants as c
from .aws import AwsAccessError, LabRoleClients, error_code

DENY_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AllAccessDisabled"})

BASELINE = {"P1": "allow", "P2": "deny", "P3": "deny"}
MARKER = {"P1": "allow", "P2": "allow", "P3": "deny"}
QUARANTINED = {"P1": "deny", "P2": "deny", "P3": "deny"}


def _probe(call: Callable[[], Any]) -> str:
    try:
        call()
        return "allow"
    except Exception as exc:
        code = error_code(exc)
        if code in DENY_CODES:
            return "deny"
        return f"error:{code or type(exc).__name__}"


def run_probes(lab: LabRoleClients) -> dict[str, str]:
    return {
        "P1": _probe(lambda: lab.iam.get_role(RoleName=c.ROLE_NAME)),
        "P2": _probe(lambda: lab.iam.list_role_policies(RoleName=c.ROLE_NAME)),
        "P3": _probe(lambda: lab.s3.list_buckets()),
    }


def wait_for(
    lab_role: Callable[[], LabRoleClients], expected: dict[str, str], *,
    attempts: int = c.PROBE_ATTEMPTS, interval: float = c.PROBE_INTERVAL_SECONDS,
    sleep: Callable[[float], None] = time.sleep, only: tuple[str, ...] = ("P1", "P2", "P3"),
) -> dict[str, Any]:
    """Probe until the results named in `only` equal `expected`, within the budget."""
    probes: dict[str, str] = {}
    try:
        lab = lab_role()
    except AwsAccessError as exc:
        return {"matched": False, "probes": {}, "tries": 0, "error": str(exc)}
    for attempt in range(1, attempts + 1):
        probes = run_probes(lab)
        if all(probes[name] == expected[name] for name in only):
            return {"matched": True, "probes": probes, "tries": attempt, "error": None}
        if attempt < attempts:
            sleep(interval)
    return {"matched": False, "probes": probes, "tries": attempts,
            "error": f"probes did not reach {_show(expected, only)} after {attempts} tries"}


def _show(expected: dict[str, str], only: tuple[str, ...]) -> str:
    return ", ".join(f"{name}={expected[name]}" for name in only)
