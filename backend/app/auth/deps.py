"""FastAPI dependencies: who is calling, and may they do this?

Every endpoint except GET /health and POST /auth/login needs a session. Requests
that change something (any method but GET, HEAD, OPTIONS) also need the
session's CSRF token in the X-CSRF-Token header.
"""
from __future__ import annotations

import hmac
from typing import Callable

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..db import get_session
from ..errors import ApiError
from ..models import Role, User, UserSession
from .service import AuthService, token_hash

SESSION_COOKIE = "cal_session"
CSRF_COOKIE = "cal_csrf"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def get_auth_service(
    session: Session = Depends(get_session), settings: Settings = Depends(get_settings)
) -> AuthService:
    return AuthService(session, settings)


def get_current_session(request: Request, auth: AuthService = Depends(get_auth_service)) -> UserSession:
    row = auth.session_for(request.cookies.get(SESSION_COOKIE, ""))
    if row is None:
        raise ApiError(401, "not_authenticated", "Log in to use CloudAttackLab.")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(token_hash(sent), row.csrf_hash):
            raise ApiError(403, "csrf_failed", "Missing or wrong CSRF token. Reload the page and try again.")
    return row


def get_current_user(row: UserSession = Depends(get_current_session)) -> User:
    return row.user


def require_role(needed: Role) -> Callable[..., User]:
    def dependency(user: User = Depends(get_current_user)) -> User:
        if not user.has_role(needed):
            raise ApiError(
                403, "forbidden", f"This needs the '{needed.value}' role; you are '{user.role}'."
            )
        return user

    dependency.__name__ = f"require_{needed.value}"
    return dependency


require_viewer = require_role(Role.viewer)
require_operator = require_role(Role.operator)
require_approver = require_role(Role.approver)
require_admin = require_role(Role.admin)
