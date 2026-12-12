"""AWS access for the AWS IAM lab: the platform roles' clients, the caller identity and
the lab role's probe clients.

Everything goes through `AwsClients`, so tests substitute Stubber-backed clients and
nothing reaches AWS. The real implementation, `BotoAwsClients`:
- exists only with AWS_LIVE_OPERATIONS=true (and so AWS_LAB_ENABLED=true);
- imports boto3 lazily (requirements-aws.txt is optional);
- reads credentials only from the AWS profile files (AWS_LAB_PROFILE), never from
  CloudAttackLab's settings, database or environment variables, and never from an EC2
  instance role, nor from legacy files (AWS_CREDENTIAL_FILE, BOTO_CONFIG, ~/.boto,
  /etc/boto.cfg), nor from a profile using web identity, credential_source,
  credential_process or SSO; after creating the session it checks which provider botocore
  chose (readiness: credential_problems, profile_problems, session_credential_problems,
  all before any network call); keeps assumed-role
  credentials in memory only;
- bounds every call (connect 5 s, read 10 s, 3 attempts), so no thread can hang on AWS.
Errors are reduced to their AWS error code: AWS messages can hold ARNs and account ids.
"""
from __future__ import annotations

import os
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Protocol

from ..config import AwsLabSettings
from . import constants as c

CLOUDTRAIL_REGION = c.IAM_CLOUDTRAIL_REGION   # the lookup region, never the lab region
PLATFORM_SESSION_SECONDS = 3600
PROBE_SESSION_SECONDS = 900          # the shortest AWS allows
SESSION_REFRESH_SECONDS = 600        # re-assume well before a session expires
PROBE_SESSION_PREFIX = "cal-d4-probe-"  # the lab role's trust policy requires it


class AwsAccessError(Exception):
    """An AWS call failed or AWS access is not configured. The message holds no AWS text."""

    def __init__(self, message: str, code: Optional[str] = None) -> None:
        super().__init__(message)
        self.code = code


def error_code(exc: BaseException) -> Optional[str]:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return (response.get("Error") or {}).get("Code")
    return None


def sanitized(exc: BaseException, what: str) -> AwsAccessError:
    code = error_code(exc)
    return AwsAccessError(f"{what} failed ({code or type(exc).__name__}).", code)


@dataclass(frozen=True)
class CallerIdentity:
    """Who the platform is in AWS, as STS reports it. Never stored or shown in full."""

    account: str
    # The lab region: the region the platform's AWS session is configured for (STS answers
    # on that region's endpoint; it does not report a region itself). Compared with the
    # authorization and the allow-list. Not the CloudTrail lookup region.
    session_region: str
    role_name: str    # the assumed role's name, e.g. cal-d4-monitor; "" if not an assumed role


@dataclass(frozen=True)
class LabRoleClients:
    """Clients acting as the lab role itself, for the probes only."""

    iam: Any
    s3: Any


class AwsClients(Protocol):
    def identity(self) -> CallerIdentity: ...
    def iam(self, role: str) -> Any: ...            # role: monitor, scenario or responder
    def cloudtrail(self) -> Any: ...                # as the monitor role, in us-east-1
    def lab_role(self) -> LabRoleClients: ...       # as cal-d4-lab, assumed by the monitor role


def role_name_of(arn: str) -> str:
    """`arn:aws:sts::<acct>:assumed-role/cal-d4-monitor/<session>` -> `cal-d4-monitor`."""
    if ":assumed-role/" not in arn:
        return ""
    return arn.split(":assumed-role/", 1)[1].split("/", 1)[0]


class BotoAwsClients:
    """The real AWS clients. Construct only when live operations are allowed."""

    def __init__(self, aws: AwsLabSettings, *, clock: Callable[[], float] = time.monotonic,
                 environ: Optional[Mapping[str, str]] = None) -> None:
        if not (aws.enabled and aws.live_operations):
            raise AwsAccessError("Live AWS operations are switched off (AWS_LIVE_OPERATIONS is not true).")
        missing = [name for name, value in (
            ("AWS_LAB_MONITOR_ROLE_ARN", aws.monitor_role_arn), ("AWS_LAB_SCENARIO_ROLE_ARN", aws.scenario_role_arn),
            ("AWS_LAB_RESPONDER_ROLE_ARN", aws.responder_role_arn)) if not value]
        if missing:
            raise AwsAccessError(f"Not configured: {', '.join(missing)}.")
        from .readiness import credential_problems, profile_problems, session_credential_problems

        environ = os.environ if environ is None else environ
        problems = credential_problems(environ) + profile_problems(aws.profile, environ)
        if problems:
            # Only the read-only profile may supply credentials (docs/aws-iam-lab.md section 7).
            raise AwsAccessError("Refusing AWS access: " + "; ".join(problems) + ".")
        try:
            import boto3
            from botocore.config import Config
        except ImportError:
            raise AwsAccessError("boto3 is not installed (backend/requirements-aws.txt).") from None
        self._boto3 = boto3
        self._config = Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 3, "mode": "standard"})
        self._aws = aws
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[float, Any]] = {}
        try:
            self._base = boto3.Session(profile_name=aws.profile)
        except Exception as exc:
            raise sanitized(exc, "Loading the AWS profile") from None
        # Which provider botocore actually chose (no network call): never a fallback.
        chosen = session_credential_problems(self._base)
        if chosen:
            raise AwsAccessError("Refusing AWS access: " + "; ".join(chosen) + ".")
        self._region = self._base.region_name
        if not self._region:
            raise AwsAccessError("The AWS profile names no region (set region in the profile or AWS_REGION).")
        if self._region not in aws.allowed_regions:
            # Checked again, against the authorization, at every run start.
            raise AwsAccessError(f"The AWS session's region '{self._region}' is not in AWS_ALLOWED_REGIONS.")

    def _assume(self, source, role_arn: str, session_name: str, seconds: int, region: str):
        try:
            sts = source.client("sts", region_name=region, config=self._config)
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name,
                                    DurationSeconds=seconds)["Credentials"]
        except Exception as exc:
            raise sanitized(exc, "Assuming a CloudAttackLab role") from None
        return self._boto3.Session(
            aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"], region_name=region,
        )

    def _session(self, role: str):
        arn = {"monitor": self._aws.monitor_role_arn, "scenario": self._aws.scenario_role_arn,
               "responder": self._aws.responder_role_arn}.get(role)
        if not arn:
            raise AwsAccessError(f"Unknown platform role '{role}'.")
        with self._lock:
            cached = self._sessions.get(role)
            if cached is not None and self._clock() - cached[0] < SESSION_REFRESH_SECONDS:
                return cached[1]
            session = self._assume(self._base, arn, f"cal-d4-{role}-{uuid.uuid4().hex[:8]}",
                                   PLATFORM_SESSION_SECONDS, self._region)
            self._sessions[role] = (self._clock(), session)
            return session

    def identity(self) -> CallerIdentity:
        try:
            sts = self._session("monitor").client("sts", region_name=self._region, config=self._config)
            answer = sts.get_caller_identity()
        except AwsAccessError:
            raise
        except Exception as exc:
            raise sanitized(exc, "STS GetCallerIdentity") from None
        if sts.meta.region_name != self._region:
            raise AwsAccessError("STS answered for another region than the session's configured region.")
        return CallerIdentity(account=str(answer.get("Account", "")), session_region=self._region,
                              role_name=role_name_of(str(answer.get("Arn", ""))))

    def iam(self, role: str):
        return self._session(role).client("iam", region_name=self._region, config=self._config)

    def cloudtrail(self):
        # IAM's events are in us-east-1's Event history, whatever the lab region.
        return self._session("monitor").client("cloudtrail", region_name=CLOUDTRAIL_REGION, config=self._config)

    def lab_role(self) -> LabRoleClients:
        account = self.identity().account
        arn = f"arn:aws:iam::{account}:role{c.ROLE_PATH}{c.ROLE_NAME}"
        session = self._assume(self._session("monitor"), arn, PROBE_SESSION_PREFIX + uuid.uuid4().hex[:8],
                               PROBE_SESSION_SECONDS, self._region)
        return LabRoleClients(iam=session.client("iam", config=self._config),
                              s3=session.client("s3", config=self._config))


def default_aws_clients(aws: AwsLabSettings) -> AwsClients:
    return BotoAwsClients(aws)
