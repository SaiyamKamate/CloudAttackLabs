"""Users, logins and sessions.

- A session token (32 random bytes) is sent once, in an HttpOnly cookie; only
  its SHA-256 is stored, so a database dump cannot be used to log in.
- Each session has a CSRF token (double-submit: a readable cookie that the
  dashboard copies into the X-CSRF-Token header). It is checked on every
  request that changes something.
- After `login_max_failures` failed logins in a row an account is locked for
  `login_lock_minutes`. Unknown usernames take as long as known ones.
- Every login, logout, failed login and user change is audited (never a password).
"""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import audit
from ..config import Settings
from ..errors import ApiError
from ..models import Role, User, UserSession
from .passwords import DUMMY_HASH, WeakPassword, check_strength, hash_password, verify_password

USERNAME_PATTERN = r"^[a-z][a-z0-9_.-]{2,63}$"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite returns naive datetimes; they are UTC."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class NewSession:
    user: User
    token: str        # goes into the HttpOnly cookie, never stored
    csrf_token: str   # goes into the readable cookie and the X-CSRF-Token header
    expires_at: datetime


class AuthService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self.session = session
        self.settings = settings

    # --- users -----------------------------------------------------------------
    def count_users(self) -> int:
        return self.session.scalar(select(func.count()).select_from(User)) or 0

    def list_users(self) -> list[User]:
        return list(self.session.scalars(select(User).order_by(User.created_at)))

    def get_user(self, user_id: uuid.UUID) -> User:
        user = self.session.get(User, user_id)
        if user is None:
            raise ApiError(404, "user_not_found", f"No user with id {user_id}.")
        return user

    def create_user(self, *, username: str, password: str, role: str, actor: str) -> User:
        _check_role(role)
        try:
            check_strength(password)
        except WeakPassword as exc:
            raise ApiError(422, "weak_password", str(exc)) from None
        user = User(username=username, password_hash=hash_password(password), role=role, is_active=True)
        self.session.add(user)
        try:
            self.session.flush()
        except IntegrityError:
            self.session.rollback()
            raise ApiError(409, "username_taken", f"A user named '{username}' already exists.") from None
        audit.record(self.session, actor=actor, action="user.created", object_type="user",
                     object_id=str(user.id), detail={"username": username, "role": role})
        self.session.commit()
        return user

    def update_user(
        self, user_id: uuid.UUID, *, actor: str, role: Optional[str] = None,
        is_active: Optional[bool] = None, password: Optional[str] = None,
    ) -> User:
        user = self.get_user(user_id)
        changes: dict = {}
        if role is not None and role != user.role:
            _check_role(role)
            if user.role == Role.admin.value:
                self._keep_one_admin(user)
            changes["role"] = {"from": user.role, "to": role}
            user.role = role
        if is_active is not None and is_active != user.is_active:
            if not is_active and user.role == Role.admin.value:
                self._keep_one_admin(user)
            changes["is_active"] = is_active
            user.is_active = is_active
        if password is not None:
            try:
                check_strength(password)
            except WeakPassword as exc:
                raise ApiError(422, "weak_password", str(exc)) from None
            user.password_hash = hash_password(password)
            user.failed_logins = 0
            user.locked_until = None
            changes["password"] = "changed"
        if changes.get("role") or "is_active" in changes or "password" in changes:
            self._revoke_sessions(user)  # a changed account logs in again
        audit.record(self.session, actor=actor, action="user.updated", object_type="user",
                     object_id=str(user.id), detail={"username": user.username, "changes": changes})
        self.session.commit()
        return user

    def _keep_one_admin(self, user: User) -> None:
        others = self.session.scalar(
            select(func.count()).select_from(User).where(
                User.role == Role.admin.value, User.is_active.is_(True), User.id != user.id
            )
        )
        if not others:
            raise ApiError(409, "last_admin", "This is the only active admin; make another user admin first.")

    # --- login / logout ----------------------------------------------------------
    def login(self, username: str, password: str) -> NewSession:
        user = self.session.scalars(select(User).where(User.username == username)).first()
        now = utcnow()
        if user is None:
            verify_password(password, DUMMY_HASH)  # same work as for a real account
            self._audit_failed(username, "unknown user")
            raise _bad_login()
        if aware(user.locked_until) is not None and aware(user.locked_until) > now:
            self._audit_failed(username, "account locked", user)
            raise ApiError(429, "account_locked", "Too many failed logins. Try again in a few minutes.")
        if not verify_password(password, user.password_hash):
            user.failed_logins = (user.failed_logins or 0) + 1
            reason = "wrong password"
            if user.failed_logins >= self.settings.login_max_failures:
                user.locked_until = now + timedelta(minutes=self.settings.login_lock_minutes)
                user.failed_logins = 0
                reason = "wrong password; account locked"
            self._audit_failed(username, reason, user)
            raise _bad_login()
        if not user.is_active:
            self._audit_failed(username, "account disabled", user)
            raise _bad_login()

        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        expires_at = now + timedelta(hours=self.settings.session_ttl_hours)
        self.session.add(UserSession(
            user_id=user.id, token_hash=token_hash(token), csrf_hash=token_hash(csrf),
            created_at=now, expires_at=expires_at, last_seen_at=now,
        ))
        user.failed_logins = 0
        user.locked_until = None
        user.last_login_at = now
        audit.record(self.session, actor=user.username, action="auth.login", object_type="user",
                     object_id=str(user.id), detail={"username": user.username})
        self.session.commit()
        return NewSession(user=user, token=token, csrf_token=csrf, expires_at=expires_at)

    def logout(self, row: UserSession) -> None:
        row.revoked_at = utcnow()
        audit.record(self.session, actor=row.user.username, action="auth.logout", object_type="user",
                     object_id=str(row.user_id), detail={"username": row.user.username})
        self.session.commit()

    def session_for(self, token: str) -> Optional[UserSession]:
        """The live session for a cookie token, or None."""
        if not token:
            return None
        row = self.session.scalars(select(UserSession).where(UserSession.token_hash == token_hash(token))).first()
        now = utcnow()
        if row is None or row.revoked_at is not None or aware(row.expires_at) <= now:
            return None
        if not row.user.is_active:
            return None
        return row

    def _revoke_sessions(self, user: User) -> None:
        now = utcnow()
        for row in self.session.scalars(
            select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        ):
            row.revoked_at = now

    def _audit_failed(self, username: str, reason: str, user: Optional[User] = None) -> None:
        audit.record(self.session, actor=audit.ANONYMOUS_ACTOR, action="auth.login_failed", object_type="user",
                     object_id=str(user.id) if user else None,
                     detail={"username": username[:64], "reason": reason})
        self.session.commit()


def _bad_login() -> ApiError:
    return ApiError(401, "invalid_credentials", "Wrong username or password.")


def _check_role(role: str) -> None:
    if role not in {r.value for r in Role}:
        raise ApiError(422, "invalid_role", f"Role must be one of: {', '.join(r.value for r in Role)}.")
