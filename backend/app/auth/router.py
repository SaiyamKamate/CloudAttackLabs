"""Login, logout, the current user, and user management (admin only)."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, StringConstraints

from ..config import Settings, get_settings
from ..models import User, UserSession
from .deps import (
    CSRF_COOKIE, SESSION_COOKIE, get_auth_service, get_current_session, get_current_user, require_admin,
)
from .service import USERNAME_PATTERN, AuthService

router = APIRouter(tags=["auth"])

Username = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, pattern=USERNAME_PATTERN)]
Password = Annotated[str, StringConstraints(min_length=1, max_length=256)]


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=1, max_length=64)]
    password: Password


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    username: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: Optional[datetime]


class LoginOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Username
    password: Password
    role: str = "viewer"


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[Password] = None


@router.post("/auth/login", response_model=LoginOut)
def login(
    body: LoginIn, response: Response,
    auth: AuthService = Depends(get_auth_service), settings: Settings = Depends(get_settings),
):
    new = auth.login(body.username, body.password)
    max_age = int(settings.session_ttl_hours * 3600)
    common = {"max_age": max_age, "samesite": "strict", "secure": settings.session_cookie_secure, "path": "/"}
    response.set_cookie(SESSION_COOKIE, new.token, httponly=True, **common)
    response.set_cookie(CSRF_COOKIE, new.csrf_token, httponly=False, **common)
    return LoginOut(user=UserOut.model_validate(new.user), csrf_token=new.csrf_token, expires_at=new.expires_at)


@router.post("/auth/logout", status_code=204)
def logout(
    response: Response,
    row: UserSession = Depends(get_current_session), auth: AuthService = Depends(get_auth_service),
):
    auth.logout(row)
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    response.status_code = 204
    return response


@router.get("/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.get("/users", response_model=list[UserOut])
def list_users(_: User = Depends(require_admin), auth: AuthService = Depends(get_auth_service)):
    return auth.list_users()


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, admin: User = Depends(require_admin), auth: AuthService = Depends(get_auth_service)):
    return auth.create_user(username=body.username, password=body.password, role=body.role, actor=admin.username)


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: UUID, body: UserUpdate,
    admin: User = Depends(require_admin), auth: AuthService = Depends(get_auth_service),
):
    return auth.update_user(
        user_id, actor=admin.username, role=body.role, is_active=body.is_active, password=body.password
    )
