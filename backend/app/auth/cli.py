"""Create or reset a dashboard user from the command line.

    docker compose exec backend python -m app.auth.cli create-user admin --role admin
    docker compose exec backend python -m app.auth.cli reset-password admin

The password is read from the terminal (not echoed), or from the environment
variable CAL_USER_PASSWORD for scripts. It never appears on the command line.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_engine
from ..errors import ApiError
from ..models import Role, User
from .service import AuthService

CLI_ACTOR = "cli"


def _password() -> str:
    value = os.environ.get("CAL_USER_PASSWORD")
    if value:
        return value
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("The passwords do not match.")
    return first


def _bootstrap(auth: AuthService) -> int:
    """Run at every backend start. Never fails the start: it only creates the first admin once."""
    if auth.count_users() > 0:
        return 0
    username = os.environ.get("CAL_ADMIN_USERNAME", "").strip().lower()
    password = os.environ.get("CAL_ADMIN_PASSWORD", "")
    if not username or not password:
        print(
            "WARNING: there are no dashboard users. Set CAL_ADMIN_USERNAME and CAL_ADMIN_PASSWORD in .env "
            "(scripts/setup.sh does) and restart the backend, or run: "
            "docker compose exec backend python -m app.auth.cli create-user <name> --role admin",
            file=sys.stderr,
        )
        return 0
    try:
        auth.create_user(username=username, password=password, role=Role.admin.value, actor=CLI_ACTOR)
    except ApiError as exc:
        print(f"WARNING: the first admin was not created: {exc.detail}", file=sys.stderr)
        return 0
    print(f"Created the first admin '{username}'. Change CAL_ADMIN_PASSWORD in .env once you have logged in.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.auth.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-user", help="create a user")
    create.add_argument("username")
    create.add_argument("--role", default=Role.viewer.value, choices=[r.value for r in Role])
    reset = commands.add_parser("reset-password", help="set a new password (also unlocks and enables)")
    reset.add_argument("username")
    commands.add_parser(
        "bootstrap",
        help="if there are no users yet, create the admin named by CAL_ADMIN_USERNAME / CAL_ADMIN_PASSWORD",
    )
    args = parser.parse_args(argv)

    with Session(get_engine(), expire_on_commit=False) as session:
        auth = AuthService(session, get_settings())
        try:
            if args.command == "bootstrap":
                return _bootstrap(auth)
            if args.command == "create-user":
                user = auth.create_user(username=args.username.lower(), password=_password(), role=args.role,
                                        actor=CLI_ACTOR)
                print(f"Created user '{user.username}' with role '{user.role}'.")
            else:
                user = session.scalars(select(User).where(User.username == args.username.lower())).first()
                if user is None:
                    print(f"No user named '{args.username}'.", file=sys.stderr)
                    return 1
                auth.update_user(user.id, actor=CLI_ACTOR, password=_password(), is_active=True)
                print(f"Password of '{user.username}' changed; their sessions were ended.")
        except ApiError as exc:
            print(exc.detail, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
