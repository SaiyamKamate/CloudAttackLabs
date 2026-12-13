"""HTTP client for the lab target (ShopCloud), per docs/shopcloud-interface.md.

The calls the platform needs: health, login, reading the protected resource,
the refused-method check, the rate limit and reset.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol

import httpx


class TargetError(Exception):
    """The target did not answer as the interface says it should."""


@dataclass(frozen=True)
class TargetHealth:
    reachable: bool                         # the target answered at all
    healthy: bool                           # ... with 200 {"status": "ok"}
    status_code: Optional[int] = None
    body: Optional[dict[str, Any]] = None   # what GET /health returned
    error: Optional[str] = None


@dataclass(frozen=True)
class LoginResult:
    ok: bool                                # the login returned 200
    status_code: Optional[int] = None
    error: Optional[str] = None             # set when the request itself failed


@dataclass(frozen=True)
class AccessResult:
    """What happened when an account logged in and asked for the protected resource."""

    login_status: Optional[int] = None      # HTTP status of POST /api/login
    status_code: Optional[int] = None       # HTTP status of GET /api/orders; None if not sent
    error: Optional[str] = None             # set when a request itself failed


# The refused-method check: fixed, so no caller can choose another endpoint or method.
METHOD_CHECK_ENDPOINT = "/api/products"
METHOD_CHECK_METHODS = ("PUT", "PATCH", "DELETE")


@dataclass(frozen=True)
class MethodCheckResult:
    """What the read-only product list answered to each method it must refuse."""

    statuses: dict[str, int] = field(default_factory=dict)  # method -> HTTP status, for each one sent
    products_unchanged: Optional[bool] = None  # None if the list could not be read before and after
    error: Optional[str] = None                # set when a request itself failed


class TargetClient(Protocol):
    def health(self) -> TargetHealth: ...
    def wait_healthy(self, timeout_seconds: float = 30) -> TargetHealth: ...
    def reset(self) -> None: ...
    def login(self, username: str, password: str) -> LoginResult: ...
    def read_orders(self, username: str, password: str) -> AccessResult: ...
    def check_refused_methods(self) -> MethodCheckResult: ...
    def set_rate_limit(
        self, enabled: bool, max_attempts: Optional[int] = None, window_seconds: Optional[int] = None
    ) -> Optional[dict[str, Any]]: ...
    def get_rate_limit(self) -> dict[str, Any]: ...
    def get_account(self, username: str) -> dict[str, Any]: ...
    def set_account_disabled(self, username: str, disabled: bool) -> dict[str, Any]: ...


ACCOUNT_FIELDS = ("username", "disabled", "active_sessions")


class HttpTargetClient:
    """Redirects are never followed (httpx's default, passed explicitly): a 3xx
    answer is just a non-200 status, so no request can leave the target."""

    def __init__(
        self, base_url: str, lab_control_token: str, *, timeout_seconds: float = 5, http: Optional[httpx.Client] = None
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = lab_control_token
        self._timeout = timeout_seconds
        self._http = http  # an httpx.Client (tests); None: one-off requests

    def _get(self, url: str, **kwargs):
        return (self._http or httpx).get(url, follow_redirects=False, **kwargs)

    def _post(self, url: str, **kwargs):
        return (self._http or httpx).post(url, follow_redirects=False, **kwargs)

    def health(self) -> TargetHealth:
        try:
            response = self._get(f"{self.base_url}/health", timeout=self._timeout)
        except httpx.HTTPError as exc:
            return TargetHealth(reachable=False, healthy=False, error=f"{type(exc).__name__}: {exc}")
        try:
            body = response.json()
        except ValueError:
            body = None
        body = body if isinstance(body, dict) else None
        healthy = response.status_code == 200 and (body or {}).get("status") == "ok"
        return TargetHealth(reachable=True, healthy=healthy, status_code=response.status_code, body=body)

    def wait_healthy(self, timeout_seconds: float = 30) -> TargetHealth:
        deadline = time.monotonic() + timeout_seconds
        while True:
            result = self.health()
            if result.healthy:
                return result
            if time.monotonic() >= deadline:
                raise TargetError(
                    f"target at {self.base_url} is not healthy: "
                    f"{result.error or f'HTTP {result.status_code} {result.body}'}"
                )
            time.sleep(1)

    def reset(self) -> None:
        try:
            response = self._post(
                f"{self.base_url}/lab/reset", headers={"X-Lab-Token": self._token}, timeout=self._timeout
            )
        except httpx.HTTPError as exc:
            raise TargetError(f"POST /lab/reset failed: {type(exc).__name__}: {exc}") from exc
        if response.status_code != 200:
            raise TargetError(f"POST /lab/reset returned HTTP {response.status_code}")

    def login(self, username: str, password: str) -> LoginResult:
        """POST /api/login. Used by the test_account pre-flight check."""
        try:
            response = self._post(
                f"{self.base_url}/api/login",
                json={"username": username, "password": password},
                timeout=self._timeout,
            )
        except httpx.HTTPError as exc:
            return LoginResult(ok=False, error=f"{type(exc).__name__}: {exc}")
        return LoginResult(ok=response.status_code == 200, status_code=response.status_code)

    def read_orders(self, username: str, password: str) -> AccessResult:
        """Log in, then GET /api/orders with that token. The token is not kept.

        Used by the access_remains_denied verification.
        """
        try:
            login = self._post(
                f"{self.base_url}/api/login",
                json={"username": username, "password": password},
                timeout=self._timeout,
            )
            if login.status_code != 200:
                return AccessResult(login_status=login.status_code, error="login did not return 200")
            token = login.json().get("token")
            if not isinstance(token, str) or not token:
                return AccessResult(login_status=200, error="login returned no token")
            response = self._get(
                f"{self.base_url}/api/orders",
                headers={"Authorization": f"Bearer {token}"},
                timeout=self._timeout,
            )
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            return AccessResult(error=f"{type(exc).__name__}: {exc}")
        return AccessResult(login_status=200, status_code=response.status_code)

    def check_refused_methods(self) -> MethodCheckResult:
        """Send PUT, PATCH and DELETE once each to the read-only product list, between two reads of it.

        No body, login or token. Stops at the first method the target accepts.
        Used by the methods_remain_refused verification.
        """
        url = f"{self.base_url}{METHOD_CHECK_ENDPOINT}"
        statuses: dict[str, int] = {}
        try:
            before = self._products(url)
            for method in METHOD_CHECK_METHODS:
                response = (self._http or httpx).request(method, url, follow_redirects=False, timeout=self._timeout)
                statuses[method] = response.status_code
                if response.is_success:
                    break
            after = self._products(url)
        except (httpx.HTTPError, TargetError) as exc:
            return MethodCheckResult(statuses=statuses, error=f"{type(exc).__name__}: {exc}")
        return MethodCheckResult(statuses=statuses, products_unchanged=after == before)

    def _products(self, url: str) -> list:
        response = self._get(url, timeout=self._timeout)
        try:
            body = response.json() if response.status_code == 200 else None
        except ValueError:
            body = None
        products = body.get("products") if isinstance(body, dict) else None
        if not isinstance(products, list):
            raise TargetError(f"GET {METHOD_CHECK_ENDPOINT} returned no product list (HTTP {response.status_code})")
        return products

    def get_rate_limit(self) -> dict[str, Any]:
        """GET /lab/rate-limit: the rate limit as the target keeps it (read-only).

        Used by the response engine to capture the state before a change and to
        verify a rollback.
        """
        try:
            response = self._get(
                f"{self.base_url}/lab/rate-limit", headers={"X-Lab-Token": self._token}, timeout=self._timeout
            )
        except httpx.HTTPError as exc:
            raise TargetError(f"GET /lab/rate-limit failed: {type(exc).__name__}: {exc}") from exc
        if response.status_code != 200:
            raise TargetError(f"GET /lab/rate-limit returned HTTP {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise TargetError("GET /lab/rate-limit did not return JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("enabled"), bool):
            raise TargetError("GET /lab/rate-limit returned an unexpected body")
        return {key: data.get(key) for key in ("enabled", "max_attempts", "window_seconds")}

    def set_rate_limit(
        self, enabled: bool, max_attempts: Optional[int] = None, window_seconds: Optional[int] = None
    ) -> Optional[dict[str, Any]]:
        """POST /lab/rate-limit. Returns the settings the target says it saved.

        Used by the temporary_rate_limit response and the disable_rate_limit cleanup step.
        """
        body: dict[str, Any] = {"enabled": enabled}
        if max_attempts is not None:
            body["max_attempts"] = max_attempts
        if window_seconds is not None:
            body["window_seconds"] = window_seconds
        try:
            response = self._post(
                f"{self.base_url}/lab/rate-limit",
                json=body,
                headers={"X-Lab-Token": self._token},
                timeout=self._timeout,
            )
        except httpx.HTTPError as exc:
            raise TargetError(f"POST /lab/rate-limit failed: {type(exc).__name__}: {exc}") from exc
        if response.status_code != 200:
            raise TargetError(f"POST /lab/rate-limit returned HTTP {response.status_code}")
        try:
            saved = response.json()
        except ValueError:
            saved = None
        return saved if isinstance(saved, dict) else None

    def get_account(self, username: str) -> dict[str, Any]:
        """GET /lab/accounts/<username>: whether a test account is suspended (read-only).

        Used by the suspend_test_account response to capture, preview and verify.
        """
        return self._account("GET", f"/lab/accounts/{username}")

    def set_account_disabled(self, username: str, disabled: bool) -> dict[str, Any]:
        """POST /lab/accounts/<username>/disable or /enable. Returns the account's new state.

        Disabling also revokes every session of the account.
        """
        return self._account("POST", f"/lab/accounts/{username}/{'disable' if disabled else 'enable'}")

    def _account(self, method: str, path: str) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {"X-Lab-Token": self._token}
        try:
            if method == "GET":
                response = self._get(url, headers=headers, timeout=self._timeout)
            else:
                response = self._post(url, headers=headers, timeout=self._timeout)
        except httpx.HTTPError as exc:
            raise TargetError(f"{method} {path} failed: {type(exc).__name__}: {exc}") from exc
        if response.status_code != 200:
            raise TargetError(f"{method} {path} returned HTTP {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise TargetError(f"{method} {path} did not return JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("disabled"), bool):
            raise TargetError(f"{method} {path} returned an unexpected body")
        result = {key: data.get(key) for key in ACCOUNT_FIELDS}
        if "sessions_revoked" in data:
            result["sessions_revoked"] = data.get("sessions_revoked")
        return result
