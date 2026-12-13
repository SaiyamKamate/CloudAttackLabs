"""Post-run verification: repeat a scenario's check once and report what happened.

A scenario asks for it by naming a check in `execution.parameters`:

    verification_check: access_remains_denied

A response action has its own verification, run by the Response Manager. The target is always the lab's
configured target; nothing here comes from a request.

methods_remain_refused sends PUT, PATCH and DELETE, so it is skipped, and reported as
not passed, when the run's script already reported that the target accepted one of them
or that the products changed (`method_control_failed`).
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Optional

from ..lab_manager.target import METHOD_CHECK_ENDPOINT, METHOD_CHECK_METHODS, TargetClient
from ..schemas.scenario import ScenarioDefinition

log = logging.getLogger("cloudattacklab.scenarios")

PARAMETER = "verification_check"


def access_remains_denied(target: TargetClient, *, username: str, password: str) -> dict[str, Any]:
    """One more GET /api/orders as `username`. Passes only if it is refused with 403."""
    result = target.read_orders(username, password)
    still_denied = result.status_code == 403
    return {
        "check": "access_remains_denied",
        "passed": still_denied,
        "still_denied": still_denied,
        "sent": {"request": "GET /api/orders", "username": username},
        "received": {"login_status": result.login_status, "status": result.status_code},
        "error": result.error,
    }


def methods_remain_refused(target: TargetClient) -> dict[str, Any]:
    """PUT, PATCH and DELETE on the product list once more. Passes only if each is
    refused with 405 and the products are the same before and after."""
    result = target.check_refused_methods()
    still_refused = all(result.statuses.get(method) == 405 for method in METHOD_CHECK_METHODS)
    return {
        "check": "methods_remain_refused",
        "passed": still_refused and result.products_unchanged is True,
        "still_refused": still_refused,
        "products_unchanged": result.products_unchanged,
        "sent": {"endpoint": METHOD_CHECK_ENDPOINT, "methods": list(METHOD_CHECK_METHODS)},
        "received": {"statuses": result.statuses},
        "error": result.error,
    }


# Checks that use the scenario's test account, and checks that need no account.
CHECKS: dict[str, Callable[..., dict[str, Any]]] = {"access_remains_denied": access_remains_denied}
ACCOUNTLESS_CHECKS: dict[str, Callable[[TargetClient], dict[str, Any]]] = {
    "methods_remain_refused": methods_remain_refused,
}


def run_verification(
    scenario: ScenarioDefinition,
    target: Optional[TargetClient],
    test_accounts: dict[str, str],
    script_summary: Optional[dict[str, Any]] = None,
) -> Optional[dict[str, Any]]:
    """The verification result for this scenario, or None if it names no check.

    Never raises: a check that cannot be run is reported as not passed, with why.
    `script_summary` is what the run's script reported, if anything.
    """
    name = scenario.execution.parameters.get(PARAMETER)
    if not name:
        return None
    username = str(scenario.execution.parameters.get("username", ""))
    accountless = ACCOUNTLESS_CHECKS.get(str(name))
    failed = {"check": str(name), "passed": False,
              "still_refused" if accountless is not None else "still_denied": None}

    check = CHECKS.get(str(name))
    if check is None and accountless is None:
        return {**failed, "error": f"unknown verification check '{name}'"}
    if accountless is not None and (script_summary or {}).get("method_control_failed"):
        # The control is known to be broken: never repeat a request that may change data.
        return {**failed, "still_refused": False, "skipped": True,
                "error": "not run: the script already found the method control broken"}
    if target is None:
        return {**failed, "error": f"'{scenario.target}' is not a configured lab target"}
    password = test_accounts.get(username)
    if accountless is None and password is None:
        return {**failed, "error": f"no credentials configured for account '{username}'"}
    try:
        if accountless is not None:
            return accountless(target)
        return check(target, username=username, password=password)
    except Exception as exc:  # the run record must still be written
        log.exception("verification '%s' failed to run", name)
        return {**failed, "error": f"{type(exc).__name__}: {exc}"}
