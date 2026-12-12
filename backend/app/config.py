"""Settings, read from environment variables (see .env.example).

Defaults are for local development only and match docker-compose.yml.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from sqlalchemy.engine import URL

REPO_ROOT = Path(__file__).resolve().parents[2]

# Synthetic lab test accounts, documented in docs/shopcloud-interface.md. Used
# by the test_account pre-flight check and the access_remains_denied
# verification (a real login with the right password). The engine never passes
# them to a scenario script. authentication_abuse uses a wrong password;
# unauthorized_resource_access must log in as lab_restricted, so it reads
# LAB_TEST_ACCOUNTS itself and otherwise uses the documented default.
DEFAULT_TEST_ACCOUNTS = {
    "lab_user": "lab-user-pass",
    "lab_restricted": "lab-restricted-pass",
}


@dataclass(frozen=True)
class AwsLabSettings:
    """The optional AWS IAM lab (demonstration 4). Everything is off unless switched on.

    `enabled` lets the platform show the lab and record experiment authorizations
    (database only). `live_operations` is a second, separate switch: without it no
    AWS API is ever called, whatever else is configured. Neither holds a
    credential: AWS access comes from the standard credential chain at run time.
    """

    enabled: bool = False                 # AWS_LAB_ENABLED
    live_operations: bool = False         # AWS_LIVE_OPERATIONS
    allowed_accounts: tuple[str, ...] = field(default=(), repr=False)  # AWS_ALLOWED_ACCOUNTS: 12-digit ids
    allowed_regions: tuple[str, ...] = ()   # AWS_ALLOWED_REGIONS, e.g. us-east-1
    # The named profile of the standard AWS config (AWS_LAB_PROFILE); empty: the default chain.
    profile: str = ""
    # The three platform roles (AWS_LAB_MONITOR_ROLE_ARN, ..._SCENARIO_..., ..._RESPONDER_...).
    # Each must be /cal-d4/<expected name> in an allow-listed account.
    monitor_role_arn: str = field(default="", repr=False)
    scenario_role_arn: str = field(default="", repr=False)
    responder_role_arn: str = field(default="", repr=False)
    # CloudTrail Event history arrives minutes late: after a run, poll this often until
    # the count settles, for at most this long (CLOUDTRAIL_SETTLE_*).
    cloudtrail_settle_interval_seconds: float = 30
    cloudtrail_settle_timeout_seconds: float = 900
    # How long after the platform's last AWSDenyAll write CloudTrail must be given before its
    # Event history is trusted to show every other attach or detach (AWS_OWNERSHIP_SETTLE_SECONDS).
    # Until then the platform cannot tell whose AWSDenyAll it is, and never detaches it.
    ownership_settle_seconds: float = 900


@dataclass(frozen=True)
class Settings:
    database_url: str
    # Lab control
    docker_bin: str
    lab_compose_file: Path
    lab_control_token: str
    lab_start_timeout_seconds: int
    # Configured lab targets: name -> base URL as seen from the backend.
    # A lab (and a scenario) may only name one of these.
    lab_targets: dict[str, str]
    # Configured container targets: target name -> lab Compose service. Every
    # Docker lab has them. A container scenario may only name one of these.
    container_targets: dict[str, str]
    # Run the optional Falco service in the lab (needs a privileged container).
    falco_enabled: bool
    # Scenario Engine
    scenarios_dir: Path
    scenario_scripts_dir: Path
    lab_test_accounts: dict[str, str]
    # Telemetry and detection
    rules_dir: Path
    telemetry_service: str               # which lab service's logs to collect
    telemetry_collect_interval_seconds: float
    telemetry_since_grace_seconds: float  # widen the collection window slightly
    # Where telemetry comes from: "docker" (the lab's container logs, the
    # default) or "loki" (the monitoring stack). No fallback between them.
    telemetry_source: str
    loki_url: str
    # Logs reach Loki a little late: after a run, poll until the count of
    # records stops growing or this timeout passes.
    loki_settle_interval_seconds: float
    loki_settle_timeout_seconds: float
    # Registered (external) targets: which addresses and ports may be registered,
    # and how long one authorization may last (targets/url_policy.py, targets/service.py).
    target_allowed_cidrs: tuple[str, ...] = ("127.0.0.0/8",)
    target_allowed_ports: tuple[int, ...] = (8090,)
    target_authorization_max_minutes: int = 60
    integration_timeout_seconds: float = 5
    # Dashboard login (app/auth/).
    session_ttl_hours: float = 12
    session_cookie_secure: bool = False   # True only if the dashboard is served over HTTPS
    login_max_failures: int = 5           # failed logins in a row before the account is locked ...
    login_lock_minutes: int = 5           # ... for this long
    # The optional AWS IAM lab; disabled unless AWS_LAB_ENABLED is set.
    aws_lab: AwsLabSettings = field(default_factory=AwsLabSettings)


TELEMETRY_SOURCES = ("docker", "loki")

# The lab's container targets (lab/docker-compose.lab.yml): target -> service.
CONTAINER_TARGETS = {"test_container": "test_container"}
# The optional Falco service in the lab compose file.
FALCO_SERVICE = "falco"


def _flag(name: str) -> bool:
    value = os.environ.get(name, "false").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off", ""):
        return False
    raise ValueError(f"{name} must be true or false, not '{value}'.")


def _database_url() -> str:
    explicit = os.environ.get("DATABASE_URL")
    if explicit:
        return explicit
    return URL.create(
        "postgresql+psycopg",
        username=os.environ.get("POSTGRES_USER", "cloudattacklab"),
        password=os.environ.get("POSTGRES_PASSWORD", "change-me-locally"),
        host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.environ.get("POSTGRES_PORT", "5432")),
        database=os.environ.get("POSTGRES_DB", "cloudattacklab"),
    ).render_as_string(hide_password=False)


@lru_cache
def get_settings() -> Settings:
    return Settings(
        database_url=_database_url(),
        docker_bin=os.environ.get("DOCKER_BIN", "docker"),
        lab_compose_file=Path(
            os.environ.get("LAB_COMPOSE_FILE", str(REPO_ROOT / "lab" / "docker-compose.lab.yml"))
        ),
        lab_control_token=os.environ.get("LAB_CONTROL_TOKEN", "lab-dev-token"),
        lab_start_timeout_seconds=int(os.environ.get("LAB_START_TIMEOUT_SECONDS", "180")),
        lab_targets={"shopcloud": os.environ.get("SHOPCLOUD_URL", "http://127.0.0.1:8081").rstrip("/")},
        container_targets=dict(CONTAINER_TARGETS),
        falco_enabled=_flag("FALCO_ENABLED"),
        scenarios_dir=Path(os.environ.get("SCENARIOS_DIR", str(REPO_ROOT / "scenarios"))),
        scenario_scripts_dir=Path(
            os.environ.get("SCENARIO_SCRIPTS_DIR", str(REPO_ROOT / "scenarios" / "scripts"))
        ),
        lab_test_accounts=_test_accounts(),
        rules_dir=Path(os.environ.get("RULES_DIR", str(REPO_ROOT / "rules"))),
        telemetry_service=os.environ.get("TELEMETRY_SERVICE", "shopcloud"),
        telemetry_collect_interval_seconds=float(os.environ.get("TELEMETRY_COLLECT_INTERVAL_SECONDS", "2")),
        telemetry_since_grace_seconds=float(os.environ.get("TELEMETRY_SINCE_GRACE_SECONDS", "3")),
        telemetry_source=_telemetry_source(),
        loki_url=os.environ.get("LOKI_URL", "http://127.0.0.1:3100").rstrip("/"),
        loki_settle_interval_seconds=float(os.environ.get("LOKI_SETTLE_INTERVAL_SECONDS", "2")),
        loki_settle_timeout_seconds=float(os.environ.get("LOKI_SETTLE_TIMEOUT_SECONDS", "20")),
        target_allowed_cidrs=_csv("TARGET_ALLOWED_CIDRS", "127.0.0.0/8"),
        target_allowed_ports=tuple(int(p) for p in _csv("TARGET_ALLOWED_PORTS", "8090")),
        target_authorization_max_minutes=int(os.environ.get("TARGET_AUTHORIZATION_MAX_MINUTES", "60")),
        integration_timeout_seconds=float(os.environ.get("INTEGRATION_TIMEOUT_SECONDS", "5")),
        session_ttl_hours=float(os.environ.get("SESSION_TTL_HOURS", "12")),
        session_cookie_secure=_flag("SESSION_COOKIE_SECURE"),
        login_max_failures=int(os.environ.get("LOGIN_MAX_FAILURES", "5")),
        login_lock_minutes=int(os.environ.get("LOGIN_LOCK_MINUTES", "5")),
        aws_lab=aws_lab_settings(),
    )


ACCOUNT_ID_PATTERN = re.compile(r"^\d{12}$")
PLATFORM_ROLE_ARN = re.compile(r"^arn:aws:iam::(\d{12}):role/cal-d4/(cal-d4-monitor|cal-d4-scenario|cal-d4-responder)$")
PROFILE_PATTERN = re.compile(r"^[A-Za-z0-9_.+=,@-]{1,64}$")
REGION_PATTERN = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")


def aws_lab_settings() -> AwsLabSettings:
    """The AWS lab switches and allow-lists. A malformed value stops the start-up with the reason."""
    enabled = _flag("AWS_LAB_ENABLED")
    live = _flag("AWS_LIVE_OPERATIONS")
    if live and not enabled:
        raise ValueError("AWS_LIVE_OPERATIONS needs AWS_LAB_ENABLED=true.")
    accounts = _csv("AWS_ALLOWED_ACCOUNTS", "")
    bad = [a for a in accounts if not ACCOUNT_ID_PATTERN.match(a)]
    if bad:
        raise ValueError(f"AWS_ALLOWED_ACCOUNTS must list 12-digit account ids; {len(bad)} value(s) are not.")
    regions = _csv("AWS_ALLOWED_REGIONS", "")
    bad = [r for r in regions if not REGION_PATTERN.match(r)]
    if bad:
        raise ValueError(f"AWS_ALLOWED_REGIONS must list region names such as us-east-1, not: {', '.join(bad)}.")
    roles = {}
    for role in ("monitor", "scenario", "responder"):
        name = f"AWS_LAB_{role.upper()}_ROLE_ARN"
        value = os.environ.get(name, "").strip()
        if value:
            match = PLATFORM_ROLE_ARN.match(value)
            # Never echo the value: it holds an account id.
            if match is None or match.group(2) != f"cal-d4-{role}":
                raise ValueError(f"{name} must be the role /cal-d4/cal-d4-{role} (arn:aws:iam::<account>:role/...).")
            if match.group(1) not in accounts:
                raise ValueError(f"{name} names an account that is not on AWS_ALLOWED_ACCOUNTS.")
        roles[f"{role}_role_arn"] = value
    profile = os.environ.get("AWS_LAB_PROFILE", "").strip()
    if profile and not PROFILE_PATTERN.match(profile):
        raise ValueError("AWS_LAB_PROFILE must be a profile name (letters, digits and _.+=,@-).")
    interval = float(os.environ.get("CLOUDTRAIL_SETTLE_INTERVAL_SECONDS", "30"))
    timeout = float(os.environ.get("CLOUDTRAIL_SETTLE_TIMEOUT_SECONDS", "900"))
    if not (1 <= interval <= 300 and interval <= timeout <= 1200):
        raise ValueError("CLOUDTRAIL_SETTLE_INTERVAL_SECONDS must be 1-300 and CLOUDTRAIL_SETTLE_TIMEOUT_SECONDS "
                         "from the interval to 1200.")
    ownership = float(os.environ.get("AWS_OWNERSHIP_SETTLE_SECONDS", "900"))
    if not 300 <= ownership <= 3600:
        raise ValueError("AWS_OWNERSHIP_SETTLE_SECONDS must be 300-3600 (CloudTrail can take 15 minutes).")
    if live:
        # Live operations only with the whole scope pinned: one sandbox account, its region,
        # and the three platform roles. (Whether they exist is checked by AWS, not here.)
        missing = [name for name, value in (
            ("AWS_ALLOWED_REGIONS", regions), ("AWS_LAB_PROFILE", profile),
            *((f"AWS_LAB_{r.upper()}_ROLE_ARN", roles[f"{r}_role_arn"])
                                               for r in ("monitor", "scenario", "responder"))) if not value]
        if len(accounts) != 1:
            raise ValueError("AWS_LIVE_OPERATIONS needs exactly one account on AWS_ALLOWED_ACCOUNTS "
                             f"(the sandbox account); {len(accounts)} are listed.")
        if missing:
            raise ValueError(f"AWS_LIVE_OPERATIONS needs {', '.join(missing)}.")
    return AwsLabSettings(
        enabled=enabled, live_operations=live, allowed_accounts=tuple(accounts), allowed_regions=tuple(regions),
        profile=profile, cloudtrail_settle_interval_seconds=interval, cloudtrail_settle_timeout_seconds=timeout,
        ownership_settle_seconds=ownership, **roles,
    )


def _csv(name: str, default: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in os.environ.get(name, default).split(",") if part.strip())


def _telemetry_source() -> str:
    value = os.environ.get("TELEMETRY_SOURCE", "docker").strip().lower()
    if value not in TELEMETRY_SOURCES:
        raise ValueError(f"TELEMETRY_SOURCE must be 'docker' or 'loki', not '{value}'.")
    return value


def _test_accounts() -> dict[str, str]:
    raw = os.environ.get("LAB_TEST_ACCOUNTS")
    if not raw:
        return dict(DEFAULT_TEST_ACCOUNTS)
    parsed = json.loads(raw)
    return {str(k): str(v) for k, v in parsed.items()}
