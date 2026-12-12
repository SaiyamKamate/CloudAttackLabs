"""Response adapters: the only code that changes a target. One interface for every kind.

The engine (engine.py) decides whether an action may run; an adapter knows how to
carry it out on one kind of target. Adapters never write to the database and
never see a secret: they get a resolved client (the bundled lab's TargetClient,
a registered target's guarded client, or the lab's Docker adapter) in the
ActionContext. Every outcome is reported, never assumed:

- execute() returns what was sent and what the target answered;
- verify() returns passed, failed or inconclusive (could not tell);
- rollback() restores the state captured before execution, and
  verify_rollback() checks that it really is restored.
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..lab_manager.adapter import LabAdapter, LabAdapterError
from ..lab_manager.container import TargetRefused, check_test_container
from ..lab_manager.target import TargetClient, TargetError
from ..response_manager.verification import (
    WRONG_PASSWORD,
    container_not_running,
    login_refused_account_disabled,
    login_returns_429,
)
from .catalog import ActionSpec
from .errors import ResponseRefused

PASSED = "passed"
FAILED = "failed"
INCONCLUSIVE = "inconclusive"


@dataclass
class ActionContext:
    """Everything an adapter may use for one action. Built by the engine's guard."""

    lab_id: str
    lab_name: str
    target_name: str                        # the lab target (e.g. "shopcloud") or the registered target's name
    registered: bool                        # a registered (external) target rather than the bundled lab
    client: Optional[TargetClient] = None   # for ShopCloud actions
    lab_adapter: Optional[LabAdapter] = None  # for container actions
    container_id: Optional[str] = None      # from the incident's evidence
    username: str = "lab_user"              # the scenario's test account, for verification logins
    sleep: Callable[[float], None] = time.sleep
    aws: Optional[Any] = None               # the AWS IAM lab only (aws_adapter.AwsActionContext)


@dataclass
class Outcome:
    outcome: str                         # passed / failed / inconclusive (verify); succeeded / failed (execute)
    detail: dict[str, Any] = field(default_factory=dict)


class ResponseAdapter(ABC):
    kind: str = ""
    actions: tuple[str, ...] = ()

    def resource_key(self, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext) -> str: ...
    def target_ref(self, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext) -> dict[str, Any]: ...

    @abstractmethod
    def validate(self, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext) -> None:
        """Raise ResponseRefused if the action cannot run on this target now. No side effects."""

    @abstractmethod
    def capture_state(self, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
        """Read-only: the state the action will change, so it can be restored. Raises on failure."""

    @abstractmethod
    def preview(self, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
        """Read-only: what would change, for a person to approve."""

    @abstractmethod
    def execute(self, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
        """Make the change. Repeating it with the same parameters is harmless. Raises on failure."""

    @abstractmethod
    def verify(self, spec: ActionSpec, parameters: dict[str, Any], ctx: ActionContext) -> Outcome: ...

    @abstractmethod
    def rollback(self, spec: ActionSpec, parameters: dict[str, Any], pre_state: dict[str, Any],
                 ctx: ActionContext) -> dict[str, Any]: ...

    @abstractmethod
    def verify_rollback(self, spec: ActionSpec, parameters: dict[str, Any], pre_state: dict[str, Any],
                        ctx: ActionContext) -> Outcome: ...

    def check_rollback(self, spec: ActionSpec, parameters: dict[str, Any], pre_state: dict[str, Any],
                       ctx: ActionContext) -> None:
        """Refuse (ResponseRefused) before anything is recorded or changed. Default: nothing to check."""


class ShopCloudRateLimitAdapter(ResponseAdapter):
    """temporary_rate_limit on ShopCloud (bundled lab or registered target), through /lab/rate-limit."""

    kind = "shopcloud_rate_limit"
    actions = ("temporary_rate_limit",)

    def resource_key(self, spec, parameters, ctx):
        return f"shopcloud:{ctx.lab_id}:rate_limit"

    def target_ref(self, spec, parameters, ctx):
        return {"lab_id": ctx.lab_id, "lab": ctx.lab_name, "target": ctx.target_name,
                "registered": ctx.registered, "setting": "login rate limit"}

    def _client(self, ctx: ActionContext) -> TargetClient:
        if ctx.client is None:
            raise ResponseRefused(409, "unknown_target", f"'{ctx.target_name}' has no HTTP control client.")
        return ctx.client

    def validate(self, spec, parameters, ctx):
        self._client(ctx)

    def capture_state(self, spec, parameters, ctx):
        return {"rate_limit": self._client(ctx).get_rate_limit()}

    def preview(self, spec, parameters, ctx):
        try:
            current = self._client(ctx).get_rate_limit()
            before = (f"enabled: {current['enabled']}, max_attempts: {current.get('max_attempts')}, "
                      f"window_seconds: {current.get('window_seconds')}")
        except (TargetError, AttributeError) as exc:
            current, before = None, f"could not be read now ({exc})"
        return {
            "resource": f"ShopCloud of {'registered target' if ctx.registered else 'lab'} '{ctx.target_name}' "
                        f"(lab {ctx.lab_name}): the login rate limit",
            "current_state": before,
            "change": (f"enable the login rate limit: at most {parameters['max_attempts']} login attempts per "
                       f"{parameters['window_seconds']} seconds"),
            "request": "POST /lab/rate-limit",
            "current": current,
        }

    def execute(self, spec, parameters, ctx):
        saved = self._client(ctx).set_rate_limit(
            enabled=True, max_attempts=parameters["max_attempts"], window_seconds=parameters["window_seconds"])
        return {"request": "POST /lab/rate-limit", "sent": {"enabled": True, **parameters}, "target_saved": saved}

    def verify(self, spec, parameters, ctx):
        result = login_returns_429(self._client(ctx), username=ctx.username, max_attempts=parameters["max_attempts"])
        statuses = result["received"]["statuses"]
        if any(status is None for status in statuses):
            return Outcome(INCONCLUSIVE, {**result, "passed": False,
                                          "reason": "some verification requests got no answer"})
        return Outcome(PASSED if result["passed"] else FAILED, result)

    def rollback(self, spec, parameters, pre_state, ctx):
        before = pre_state.get("rate_limit") or {}
        if not isinstance(before.get("enabled"), bool):
            raise ResponseRefused(409, "rollback_state_unknown", "The rate limit before execution was not captured.")
        saved = self._client(ctx).set_rate_limit(
            enabled=before["enabled"], max_attempts=before.get("max_attempts"),
            window_seconds=before.get("window_seconds"))
        return {"request": "POST /lab/rate-limit", "sent": before, "target_saved": saved}

    def verify_rollback(self, spec, parameters, pre_state, ctx):
        expected = pre_state.get("rate_limit") or {}
        client = self._client(ctx)
        try:
            now = client.get_rate_limit()
        except TargetError as exc:
            return Outcome(INCONCLUSIVE, {"check": "rate_limit_restored", "error": str(exc)})
        same = all(now.get(k) == expected.get(k) for k in ("enabled", "max_attempts", "window_seconds")
                   if expected.get(k) is not None)
        detail: dict[str, Any] = {"check": "rate_limit_restored", "expected": expected, "found": now}
        if same and expected.get("enabled") is False:
            # The setting says off; one wrong login must not be refused with 429.
            probe = client.login(ctx.username, WRONG_PASSWORD)
            detail["probe"] = {"request": "POST /api/login", "status": probe.status_code}
            if probe.status_code is None:
                return Outcome(INCONCLUSIVE, detail)
            same = probe.status_code != 429
        return Outcome(PASSED if same else FAILED, detail)


class ShopCloudAccountAdapter(ResponseAdapter):
    """suspend_test_account on ShopCloud (bundled lab or registered target), through /lab/accounts.

    The account always comes from the incident's evidence (parameters["username"], set by the
    engine), never from a request; ShopCloud itself only lets its seeded test accounts change.
    """

    kind = "shopcloud_account"
    actions = ("suspend_test_account",)

    def resource_key(self, spec, parameters, ctx):
        return f"shopcloud:{ctx.lab_id}:account:{parameters.get('username')}"

    def target_ref(self, spec, parameters, ctx):
        return {"lab_id": ctx.lab_id, "lab": ctx.lab_name, "target": ctx.target_name,
                "registered": ctx.registered, "account": parameters.get("username")}

    def _client(self, ctx: ActionContext) -> TargetClient:
        if ctx.client is None:
            raise ResponseRefused(409, "unknown_target", f"'{ctx.target_name}' has no HTTP control client.")
        return ctx.client

    @staticmethod
    def _username(parameters) -> str:
        username = parameters.get("username")
        if not isinstance(username, str) or not username:
            raise ResponseRefused(409, "no_account", "suspend_test_account needs the account from the evidence.")
        return username

    def validate(self, spec, parameters, ctx):
        self._client(ctx)
        self._username(parameters)

    def capture_state(self, spec, parameters, ctx):
        return {"account": self._client(ctx).get_account(self._username(parameters))}

    def preview(self, spec, parameters, ctx):
        username = self._username(parameters)
        try:
            current = self._client(ctx).get_account(username)
            before = (f"{'suspended' if current['disabled'] else 'enabled'}, "
                      f"{current.get('active_sessions')} active session(s)")
        except (TargetError, AttributeError) as exc:
            current, before = None, f"could not be read now ({exc})"
        return {
            "resource": f"test account '{username}' on ShopCloud of "
                        f"{'registered target' if ctx.registered else 'lab'} '{ctx.target_name}' (lab {ctx.lab_name})",
            "current_state": before,
            "change": f"suspend '{username}': every login is refused and every session it holds is revoked",
            "request": f"POST /lab/accounts/{username}/disable",
            "current": current,
        }

    def execute(self, spec, parameters, ctx):
        username = self._username(parameters)
        saved = self._client(ctx).set_account_disabled(username, True)
        return {"request": f"POST /lab/accounts/{username}/disable", "sent": {"username": username},
                "target_saved": saved}

    def verify(self, spec, parameters, ctx):
        try:
            result = login_refused_account_disabled(self._client(ctx), username=self._username(parameters))
        except TargetError as exc:
            return Outcome(INCONCLUSIVE, {"check": "login_refused_account_disabled", "passed": False,
                                          "error": str(exc)})
        if result["received"]["login_status"] is None:
            return Outcome(INCONCLUSIVE, {**result, "passed": False,
                                          "reason": "the verification login got no answer"})
        return Outcome(PASSED if result["passed"] else FAILED, result)

    def rollback(self, spec, parameters, pre_state, ctx):
        username = self._username(parameters)
        before = pre_state.get("account") or {}
        if not isinstance(before.get("disabled"), bool):
            raise ResponseRefused(409, "rollback_state_unknown", "The account's state before execution was not captured.")
        saved = self._client(ctx).set_account_disabled(username, before["disabled"])
        action = "disable" if before["disabled"] else "enable"
        return {"request": f"POST /lab/accounts/{username}/{action}", "sent": {"disabled": before["disabled"]},
                "target_saved": saved}

    def verify_rollback(self, spec, parameters, pre_state, ctx):
        username = self._username(parameters)
        expected = (pre_state.get("account") or {}).get("disabled")
        client = self._client(ctx)
        try:
            now = client.get_account(username)
        except TargetError as exc:
            return Outcome(INCONCLUSIVE, {"check": "account_restored", "error": str(exc)})
        detail: dict[str, Any] = {"check": "account_restored", "expected_disabled": expected, "found": now}
        same = now.get("disabled") == expected
        if same and expected is False:
            # Enabled again: a wrong login must be refused as a wrong password (401), not as suspended (403).
            probe = client.login(username, WRONG_PASSWORD)
            detail["probe"] = {"request": "POST /api/login", "status": probe.status_code}
            if probe.status_code is None:
                return Outcome(INCONCLUSIVE, detail)
            same = probe.status_code == 401
        return Outcome(PASSED if same else FAILED, detail)


class DockerTestContainerAdapter(ResponseAdapter):
    """stop_container on the bundled lab's test container (label and project checked before acting)."""

    kind = "docker_test_container"
    actions = ("stop_container",)

    def resource_key(self, spec, parameters, ctx):
        return f"docker:{ctx.container_id}"

    def target_ref(self, spec, parameters, ctx):
        return {"lab_id": ctx.lab_id, "lab": ctx.lab_name, "container_id": ctx.container_id}

    def _adapter(self, ctx: ActionContext) -> LabAdapter:
        if ctx.lab_adapter is None:
            raise ResponseRefused(409, "no_lab_adapter", "stop_container needs the lab adapter.")
        return ctx.lab_adapter

    def validate(self, spec, parameters, ctx):
        adapter = self._adapter(ctx)
        try:
            info = adapter.inspect(ctx.container_id)
            check_test_container(info, adapter.project)
        except TargetRefused as exc:
            raise ResponseRefused(409, "target_refused", f"stop_container refused: {exc}.") from exc
        except LabAdapterError as exc:
            raise ResponseRefused(
                409, "container_not_found",
                f"Container {ctx.container_id} from this incident cannot be inspected ({exc}); "
                "it may have been recreated by cleanup or a lab reset.") from exc
        if not info.running:
            raise ResponseRefused(409, "container_not_running", f"Container {info.name} is already stopped.")

    def capture_state(self, spec, parameters, ctx):
        info = self._adapter(ctx).inspect(ctx.container_id)
        return {"container": {"id": info.id, "name": info.name, "running": info.running}}

    def preview(self, spec, parameters, ctx):
        try:
            info = self._adapter(ctx).inspect(ctx.container_id)
            name, state = info.name, "running" if info.running else "stopped"
        except LabAdapterError as exc:
            name, state = ctx.container_id, f"could not be inspected now ({exc})"
        return {
            "resource": f"container {name} (the test container of lab {ctx.lab_name})",
            "current_state": state,
            "change": "docker stop (5-second grace period)",
            "request": "docker stop",
        }

    def execute(self, spec, parameters, ctx):
        try:
            stopped = self._adapter(ctx).stop_test_container(ctx.container_id)
        except TargetRefused as exc:
            raise ResponseRefused(409, "target_refused", f"stop_container refused: {exc}.") from exc
        return {"request": "docker stop", "container": stopped.name, "container_id": stopped.short_id}

    def verify(self, spec, parameters, ctx):
        adapter = self._adapter(ctx)
        policy = spec.verification
        last: dict[str, Any] = {}
        for attempt in range(max(1, policy.attempts)):
            if attempt:
                ctx.sleep(policy.interval_seconds)
            try:
                last = container_not_running(adapter, ctx.container_id)
            except LabAdapterError as exc:
                last = {"check": "container_not_running", "passed": False, "error": str(exc)}
                continue
            if last["passed"]:
                return Outcome(PASSED, last)
        if "error" in last:
            return Outcome(INCONCLUSIVE, last)
        return Outcome(FAILED, last)

    def rollback(self, spec, parameters, pre_state, ctx):
        before = pre_state.get("container") or {}
        if before.get("running") is not True:
            raise ResponseRefused(409, "rollback_state_unknown",
                                  "The container was not recorded as running before the action; nothing to restore.")
        adapter = self._adapter(ctx)
        try:
            info = adapter.start_test_container(ctx.container_id)
        except TargetRefused as exc:
            raise ResponseRefused(409, "target_refused", f"rollback refused: {exc}.") from exc
        return {"request": "docker start", "container": info.name, "container_id": info.short_id}

    def verify_rollback(self, spec, parameters, pre_state, ctx):
        try:
            info = self._adapter(ctx).inspect(ctx.container_id)
        except LabAdapterError as exc:
            return Outcome(INCONCLUSIVE, {"check": "container_running", "error": str(exc)})
        detail = {"check": "container_running", "sent": {"request": "docker inspect", "container": info.name},
                  "received": {"running": info.running}}
        return Outcome(PASSED if info.running else FAILED, detail)


from .aws_adapter import AwsIamQuarantineAdapter  # noqa: E402  (it builds on the classes above)

ADAPTERS: dict[str, ResponseAdapter] = {
    adapter.kind: adapter
    for adapter in (ShopCloudRateLimitAdapter(), ShopCloudAccountAdapter(), DockerTestContainerAdapter(),
                    AwsIamQuarantineAdapter())
}


def get_adapter(kind: str) -> ResponseAdapter:
    adapter = ADAPTERS.get(kind)
    if adapter is None:
        raise ResponseRefused(409, "action_not_supported", f"No response adapter '{kind}'.")
    return adapter
