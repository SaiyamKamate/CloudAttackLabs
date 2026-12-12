"""Is this backend safely configured for live AWS operations? Checked without calling AWS.

    python -m app.cloud_lab.readiness        (inside the backend container, or with the
                                              backend's environment exported)

Prints one line per check and exits 1 if any check fails. It never prints a value: no
account id, ARN, profile content, key or token, only names, yes/no and counts. Passing it
does not prove the IAM roles exist or are right; that is the IAM policy simulator's job
(backend/scripts/aws_iam_simulation_plan.py) and the controlled live test's
(docs/aws-live-test-checklist.md).

The credential rules are the same functions BotoAwsClients enforces, so the readiness check
and real client construction cannot disagree:
- `credential_problems`: no environment, container, web-identity, instance-metadata or legacy
  (AWS_CREDENTIAL_FILE, BOTO_CONFIG, ~/.boto, /etc/boto.cfg) credential source;
- `profile_problems`: the named profile exists, and it and every `source_profile` it chains to
  set none of FORBIDDEN_PROFILE_KEYS, ending in a profile that holds static keys;
- `session_credential_problems`: once the session exists, botocore's chosen credential
  provider is on ALLOWED_CREDENTIAL_METHODS. Reading the method makes no network call.
All read names only (environment variable names, profile section and key names, provider
method names), never a value or a path, and make no network call.
"""
from __future__ import annotations

import configparser
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Optional

from ..config import AwsLabSettings
from . import constants as c

STATIC_CREDENTIAL_VARIABLES = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                               "AWS_SECURITY_TOKEN")
# Sources of credentials the lab must never fall back to.
FORBIDDEN_SOURCE_VARIABLES = ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                              "AWS_WEB_IDENTITY_TOKEN_FILE",
                              # botocore's legacy providers: a credentials file, and a boto2 config.
                              "AWS_CREDENTIAL_FILE", "BOTO_CONFIG")
# Legacy boto2 config files botocore reads after the profile (BotoProvider), as
# (description, location); "~" is the home folder of the backend's environment.
LEGACY_BOTO_FILES = (("a boto configuration file in the home folder (~/.boto)", "~/.boto"),
                     ("a system boto configuration file (/etc/boto.cfg)", "/etc/boto.cfg"))
# Profile keys that make botocore get credentials from somewhere other than the profile files:
# another identity provider, a local command run at session creation, or an SSO token cache.
FORBIDDEN_PROFILE_KEYS = ("web_identity_token_file", "credential_source", "credential_process",
                          "sso_session", "sso_start_url")
# The only credential providers botocore may choose: static keys from the credentials or
# config file, or an assumed role whose source profile holds such keys.
ALLOWED_CREDENTIAL_METHODS = frozenset({"shared-credentials-file", "config-file", "assume-role"})
MAX_SOURCE_PROFILES = 5
PINNED_BOTO3 = "1.44.22"
MIN_OWNERSHIP_SETTLE_SECONDS = 900


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str
    required: bool = True     # a failed optional check is a warning


def credential_problems(environ: Mapping[str, str]) -> list[str]:
    """Ways AWS credentials could reach the platform other than the read-only profile."""
    problems = [f"{name} is set: credentials must come from the read-only AWS profile, never the environment"
                for name in STATIC_CREDENTIAL_VARIABLES if environ.get(name)]
    problems += [f"{name} is set: the lab never uses container or web-identity credentials"
                 for name in FORBIDDEN_SOURCE_VARIABLES if environ.get(name)]
    if environ.get("AWS_EC2_METADATA_DISABLED", "").strip().lower() != "true":
        problems.append("AWS_EC2_METADATA_DISABLED is not true: an EC2 instance role could be used as a fallback")
    problems += [f"{what} exists: botocore would fall back to it; remove it"
                 for what, location in LEGACY_BOTO_FILES if _legacy_path(location, environ).exists()]
    return problems


def _legacy_path(location: str, environ: Mapping[str, str]) -> Path:
    if location.startswith("~/"):
        home = environ.get("HOME") or os.path.expanduser("~")
        return Path(home) / location[2:]
    return Path(location)


def session_credential_problems(session) -> list[str]:
    """After the session exists: which provider botocore chose. Reads only the method name
    (no key, no network call: an assumed role is resolved lazily)."""
    try:
        credentials = session.get_credentials()
    except Exception as exc:  # noqa: BLE001 - its text may hold a path or a value
        return [f"the profile's credentials cannot be loaded ({type(exc).__name__})"]
    if credentials is None:
        return ["botocore found no credentials for the profile"]
    method = getattr(credentials, "method", None)
    if method not in ALLOWED_CREDENTIAL_METHODS:
        return [f"botocore chose the credential provider '{method}': only "
                f"{', '.join(sorted(ALLOWED_CREDENTIAL_METHODS))} are allowed"]
    return []


def profile_files(environ: Mapping[str, str]) -> tuple[Path, Path]:
    """Where botocore reads profiles: AWS_CONFIG_FILE / AWS_SHARED_CREDENTIALS_FILE or ~/.aws."""
    config = environ.get("AWS_CONFIG_FILE") or os.path.join("~", ".aws", "config")
    credentials = environ.get("AWS_SHARED_CREDENTIALS_FILE") or os.path.join("~", ".aws", "credentials")
    return Path(os.path.expanduser(config)), Path(os.path.expanduser(credentials))


def _profile_keys(profile: str, environ: Mapping[str, str]) -> Optional[set[str]]:
    """The key NAMES of one profile across both files (None: in neither). Values are never kept."""
    config, credentials = profile_files(environ)
    keys: Optional[set[str]] = None
    for path, section in ((config, profile if profile == "default" else f"profile {profile}"),
                          (credentials, profile)):
        if not path.is_file():
            continue
        parser = configparser.RawConfigParser()
        try:
            parser.read(path, encoding="utf-8")
        except (configparser.Error, OSError, UnicodeDecodeError):
            raise ValueError("an AWS profile file cannot be read or parsed") from None
        if parser.has_section(section):
            keys = (keys or set()) | set(parser.options(section))
    return keys


def _source_profile_name(profile: str, environ: Mapping[str, str]) -> Optional[str]:
    """The source_profile a profile names (a profile name, not a secret)."""
    config, credentials = profile_files(environ)
    for path, section in ((config, profile if profile == "default" else f"profile {profile}"),
                          (credentials, profile)):
        if path.is_file():
            parser = configparser.RawConfigParser()
            parser.read(path, encoding="utf-8")
            if parser.has_section(section) and parser.has_option(section, "source_profile"):
                return parser.get(section, "source_profile").strip()
    return None


def profile_problems(profile: str, environ: Mapping[str, str]) -> list[str]:
    """Why the named profile may not be used: unset, missing, (itself or any source_profile it
    chains to) setting a FORBIDDEN_PROFILE_KEYS key, or a chain that ends in a profile holding
    no static keys (botocore would then look elsewhere). Reads local files only; messages hold
    profile and key names, never a value."""
    if not profile:
        return ["AWS_LAB_PROFILE is not set: name the dedicated cal-d4 profile (the default profile is never used)"]
    problems: list[str] = []
    seen: list[str] = []
    name: Optional[str] = profile
    try:
        while name and len(seen) < MAX_SOURCE_PROFILES:
            if name in seen:
                return problems + [f"profile '{profile}' has a source_profile loop"]
            seen.append(name)
            keys = _profile_keys(name, environ)
            if keys is None:
                return problems + [f"profile '{name}' is in neither AWS profile file"]
            problems += [f"profile '{name}' sets {key}: credentials must come from the profile files only"
                         for key in FORBIDDEN_PROFILE_KEYS if key in keys]
            if "source_profile" not in keys and "aws_access_key_id" not in keys:
                problems.append(f"profile '{name}' holds no access key and names no source_profile: "
                                "botocore would look for credentials elsewhere")
            name = _source_profile_name(name, environ) if "source_profile" in keys else None
        if name:
            problems.append(f"profile '{profile}' chains more than {MAX_SOURCE_PROFILES} source profiles")
    except ValueError as exc:
        problems.append(str(exc))
    return problems


def _not_writable(path: Path) -> bool:
    return not os.access(path, os.W_OK)


def _file_check(label: str, path: Optional[Path], *, required: bool) -> list[Check]:
    if path is None:
        return [Check(f"{label} file", not required, "not configured", required)]
    if not path.is_file():
        return [Check(f"{label} file", not required, "not found at the configured path", required)]
    checks = [Check(f"{label} file", os.access(path, os.R_OK), "readable" if os.access(path, os.R_OK)
                    else "not readable", required)]
    checks.append(Check(f"{label} file read-only", _not_writable(path),
                        "this process cannot write it" if _not_writable(path)
                        else "writable by the backend: mount it read-only", True))
    mode = path.stat().st_mode
    checks.append(Check(f"{label} file not world-readable", not mode & stat.S_IROTH,
                        "permissions are private" if not mode & stat.S_IROTH else "readable by every user",
                        False))
    return checks


def _profile_checks(profile: str, environ: Mapping[str, str]) -> list[Check]:
    problems = profile_problems(profile, environ)
    if problems:
        return [Check("AWS profile", False, "; ".join(problems))]
    keys = _profile_keys(profile, environ) or set()
    checks = [Check("AWS profile", True, "found; static keys in the profile files, no other credential source")]
    checks.append(Check("AWS profile region", "region" in keys,
                        "names a region" if "region" in keys else "names no region"))
    long_lived = "aws_access_key_id" in keys and "aws_session_token" not in keys
    checks.append(Check("AWS profile short-lived credentials", not long_lived,
                        "no long-lived access key in the profile" if not long_lived
                        else "holds a long-lived access key: prefer IAM Identity Center or a role", False))
    return checks


def readiness(aws: AwsLabSettings, environ: Mapping[str, str] = os.environ, *,
              boto3_version: Optional[Callable[[], Optional[str]]] = None,
              session_factory: Optional[Callable[[str], object]] = None) -> list[Check]:
    """`session_factory(profile)` builds the session whose credential provider is checked
    (tests pass one). Without it the check runs only against this process's own environment
    (`environ is os.environ`), the one botocore reads."""
    checks = [
        Check("AWS_LAB_ENABLED", aws.enabled, "true" if aws.enabled else "false (the lab is off)"),
        Check("AWS_LIVE_OPERATIONS", aws.live_operations,
              "true" if aws.live_operations else "false (no AWS call is ever made)"),
        Check("AWS_ALLOWED_ACCOUNTS", len(aws.allowed_accounts) == 1,
              f"{len(aws.allowed_accounts)} account(s); exactly one sandbox account is expected"),
        Check("AWS_ALLOWED_REGIONS", bool(aws.allowed_regions), f"{len(aws.allowed_regions)} region(s)"),
    ]
    for role in ("monitor", "scenario", "responder"):
        value = getattr(aws, f"{role}_role_arn")
        checks.append(Check(f"AWS_LAB_{role.upper()}_ROLE_ARN", bool(value),
                            f"set (/cal-d4/cal-d4-{role}, allow-listed account)" if value else "not set"))
    problems = credential_problems(environ)
    checks.append(Check("credential sources", not problems, "; ".join(problems) or
                        "no environment, container, web-identity or instance-metadata credentials"))
    version = (boto3_version or _boto3_version)()
    checks.append(Check("boto3", version == PINNED_BOTO3,
                        f"installed {version}" if version else "not installed (build with WITH_AWS=true)"))
    config = Path(environ["AWS_CONFIG_FILE"]) if environ.get("AWS_CONFIG_FILE") else None
    credentials = (Path(environ["AWS_SHARED_CREDENTIALS_FILE"]) if environ.get("AWS_SHARED_CREDENTIALS_FILE")
                   else None)
    checks += _file_check("AWS config", config, required=True)
    checks += _file_check("AWS credentials", credentials, required=False)
    checks += _profile_checks(aws.profile, environ)
    checks.append(_session_check(aws.profile, environ, session_factory,
                                 ready_so_far=not problems and not profile_problems(aws.profile, environ)
                                 and version is not None))
    checks.append(Check("AWS_OWNERSHIP_SETTLE_SECONDS", aws.ownership_settle_seconds >= MIN_OWNERSHIP_SETTLE_SECONDS,
                        f"{aws.ownership_settle_seconds:.0f} s (CloudTrail can take 15 minutes)", False))
    checks.append(Check("CloudTrail lookup region", True, f"{c.IAM_CLOUDTRAIL_REGION} (fixed in code)"))
    return checks


def _session_check(profile: str, environ: Mapping[str, str], factory, *, ready_so_far: bool) -> Check:
    """The same post-session check BotoAwsClients makes, without any network call."""
    name = "AWS credential provider"
    if not ready_so_far:
        return Check(name, False, "not checked: fix the credential, profile and boto3 checks first")
    if factory is None:
        if environ is not os.environ:
            return Check(name, False, "not checked: only the process environment can be checked")
        import boto3

        factory = lambda p: boto3.Session(profile_name=p)  # noqa: E731
    try:
        session = factory(profile)
    except Exception as exc:  # noqa: BLE001 - its text may hold a path
        return Check(name, False, f"the profile cannot be loaded ({type(exc).__name__})")
    problems = session_credential_problems(session)
    return Check(name, not problems, "; ".join(problems) or "botocore uses the profile's own credentials")


def _boto3_version() -> Optional[str]:
    try:
        import boto3
    except ImportError:
        return None
    return getattr(boto3, "__version__", None)


def ready(checks: list[Check]) -> bool:
    return all(check.ok for check in checks if check.required)


def main() -> int:
    from ..config import aws_lab_settings

    try:
        aws = aws_lab_settings()
    except ValueError as exc:
        print(f"FAIL  configuration: {exc}")
        return 1
    checks = readiness(aws)
    for check in checks:
        mark = "ok  " if check.ok else ("FAIL" if check.required else "warn")
        print(f"{mark}  {check.name}: {check.detail}")
    verdict = ready(checks)
    print("ready for live AWS operations" if verdict else "NOT ready for live AWS operations")
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
