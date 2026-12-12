"""D4 phase 5: the IAM templates' expected decisions, the policy-simulator plan, the
optional AWS build, the opt-in Compose override and the live-operation readiness checks.
Nothing here calls AWS, Docker or the network.
"""
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest
import yaml

from app.cloud_lab import constants as c
from app.cloud_lab import policies as p
from app.cloud_lab import readiness as r
from app.cloud_lab import simulation as sim
from app.config import AwsLabSettings
from iam_eval import _conditions_match, allowed

ROOT = Path(__file__).resolve().parents[2]
ACCOUNT = "123456789012"   # AWS's documentation example
OPERATOR = f"arn:aws:iam::{ACCOUNT}:role/OperatorSSO"


def _script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "backend" / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _evaluate(case):
    identity, boundary = sim.case_documents(case, ACCOUNT)
    return allowed(case.action, case.resource_for(ACCOUNT), identity=identity, boundary=boundary,
                   context=case.context_for(ACCOUNT))


# --- the templates' expected decisions ---------------------------------------------------
@pytest.mark.parametrize("case", sim.CASES, ids=lambda case: case.id)
def test_every_expected_decision_holds_for_the_templates(case):
    assert _evaluate(case) is (case.expected == sim.ALLOWED), f"{case.principal} {case.action}: {case.why}"


def test_the_plan_covers_every_principal_and_both_outcomes():
    for name in sim.PRINCIPALS:
        outcomes = {case.expected for case in sim.CASES if case.principal == name}
        assert outcomes, name
    for name in ("cal-d4-monitor", "cal-d4-scenario", "cal-d4-responder"):
        assert {case.expected for case in sim.CASES if case.principal == name} == {sim.ALLOWED, sim.DENIED}
    assert len({case.id for case in sim.CASES}) == len(sim.CASES)


def test_the_platform_boundary_is_the_union_of_the_platform_roles_and_nothing_more():
    """Every allowed platform-role case is inside the boundary; the boundary alone grants
    nothing outside the lab role and its two policies."""
    boundary = [p.platform_boundary_document(ACCOUNT)]
    for case in sim.CASES:
        if case.principal in ("cal-d4-monitor", "cal-d4-scenario", "cal-d4-responder") and case.expected == sim.ALLOWED:
            assert allowed(case.action, case.resource_for(ACCOUNT), identity=boundary,
                           context=case.context_for(ACCOUNT)), case.id
    for statement in p.platform_boundary_document(ACCOUNT)["Statement"]:
        assert statement["Effect"] == "Allow"
        resources = statement["Resource"] if isinstance(statement["Resource"], list) else [statement["Resource"]]
        for resource in resources:
            assert resource in (p.role_arn(ACCOUNT), p.baseline_arn(ACCOUNT), p.boundary_arn(ACCOUNT)) or (
                resource == "*" and statement["Action"] == "cloudtrail:LookupEvents"), statement
    for action in ("iam:CreateUser", "iam:PassRole", "s3:GetObject", "ec2:RunInstances", "sts:AssumeRole",
                   "iam:PutRolePermissionsBoundary", "iam:DeletePolicy"):
        assert not allowed(action, "*", identity=boundary, context={"aws:RequestedRegion": "us-east-1"}), action


def test_every_platform_role_is_denied_changing_any_boundary():
    for document in (p.monitor_role_document, p.scenario_role_document, p.responder_role_document):
        for action in ("iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
                       "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicy"):
            for resource in (p.role_arn(ACCOUNT, "cal-d4-responder", "/cal-d4/"), p.platform_boundary_arn(ACCOUNT)):
                assert not allowed(action, resource, identity=[document(ACCOUNT), sim.ADMINISTRATOR_ACCESS],
                                   context={"iam:PolicyARN": p.QUARANTINE_ARN}), (document.__name__, action)


def test_platform_roles_trust_only_the_operator_with_platform_session_names():
    (statement,) = p.platform_role_trust_document(OPERATOR)["Statement"]
    assert statement["Principal"] == {"AWS": OPERATOR} and statement["Action"] == "sts:AssumeRole"
    assert _conditions_match(statement, {"sts:RoleSessionName": "cal-d4-monitor-1a2b3c4d"})
    assert not _conditions_match(statement, {"sts:RoleSessionName": "console-session"})
    assert not _conditions_match(statement, {})


def test_cloudtrail_lookups_are_limited_to_us_east_1():
    monitor = [p.monitor_role_document(ACCOUNT)]
    assert allowed("cloudtrail:LookupEvents", "*", identity=monitor, context={"aws:RequestedRegion": "us-east-1"})
    assert not allowed("cloudtrail:LookupEvents", "*", identity=monitor, context={"aws:RequestedRegion": "eu-west-1"})
    assert not allowed("cloudtrail:LookupEvents", "*", identity=monitor)


def test_templates_hold_placeholders_and_no_account_id():
    folder = ROOT / "lab" / "aws-iam"
    for path in folder.glob("*.json"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"\d{12}", text), path.name
        json.loads(text)
    boundary = json.loads((folder / "cal-d4-platform-boundary.json").read_text(encoding="utf-8"))
    assert boundary == p.platform_boundary_document("${ACCOUNT_ID}")


# --- the policy-simulator plan ------------------------------------------------------------
@pytest.fixture
def plan():
    return _script("aws_iam_simulation_plan")


def _answer(out, stage, case, decision):
    path = out / "results" / stage / f"{case.id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"EvaluationResults": [
        {"EvalActionName": case.action, "EvalResourceName": case.resource_for(ACCOUNT),
         "EvalDecision": decision}]}), encoding="utf-8")


def test_render_writes_read_only_simulator_commands_outside_the_repository(plan, tmp_path):
    out = tmp_path / "sim"
    written = plan.render(ACCOUNT, OPERATOR, out)
    assert "expected.json" in written and "simulate-before-create.sh" in written
    before = (out / "simulate-before-create.sh").read_text(encoding="utf-8")
    after = (out / "simulate-after-create.sh").read_text(encoding="utf-8")
    commands = [line for line in (before + after).splitlines() if line.startswith("aws ")]
    assert len([line for line in before.splitlines() if line.startswith("aws ")]) == len(sim.CASES)
    # Only the two read-only simulator APIs, never a call that changes anything.
    assert {line.split()[2] for line in commands} == {"simulate-custom-policy", "simulate-principal-policy"}
    assert all(" > results/" in line for line in commands)
    assert "--profile" not in before and "secret" not in (before + after).lower()
    filled = json.loads((out / "policies" / "cal-d4-responder-policy.json").read_text(encoding="utf-8"))
    assert filled == p.responder_role_document(ACCOUNT)
    expected = json.loads((out / "expected.json").read_text(encoding="utf-8"))
    assert len(expected) == len(sim.CASES) and ACCOUNT not in json.dumps(expected)


@pytest.mark.parametrize("account, operator, message", [
    ("12345", OPERATOR, "12 digits"),
    (ACCOUNT, "arn:aws:iam::210987654321:role/Other", "in that account"),
    (ACCOUNT, "not-an-arn", "in that account"),
    (ACCOUNT, f"arn:aws:sts::{ACCOUNT}:assumed-role/OperatorSSO/someone", "not an assumed-role session"),
    (ACCOUNT, f"arn:aws:sts::{ACCOUNT}:role/OperatorSSO", "not an assumed-role session"),
])
def test_render_refuses_malformed_input(plan, tmp_path, account, operator, message):
    with pytest.raises(SystemExit, match=message):
        plan.render(account, operator, tmp_path / "sim")


def test_render_accepts_an_identity_center_role_with_its_path(plan, tmp_path):
    sso = f"arn:aws:iam::{ACCOUNT}:role/aws-reserved/sso.amazonaws.com/us-east-1/AWSReservedSSO_CalOperator_0a1b2c3d"
    plan.render(ACCOUNT, sso, tmp_path / "sim")
    trust = json.loads((tmp_path / "sim" / "policies" / "cal-d4-platform-trust.json").read_text(encoding="utf-8"))
    assert trust["Statement"][0]["Principal"] == {"AWS": sso}


def test_render_refuses_to_write_inside_the_repository(plan):
    with pytest.raises(SystemExit, match="outside"):
        plan.render(ACCOUNT, OPERATOR, ROOT / "evidence" / "sim")
    assert not (ROOT / "evidence" / "sim").exists()


def test_check_passes_matching_answers_and_reports_every_difference(plan, tmp_path):
    out = tmp_path / "sim"
    plan.render(ACCOUNT, OPERATOR, out)
    for case in sim.CASES:
        decision = "allowed" if _evaluate(case) else "implicitDeny"
        _answer(out, "before", case, decision)
    passed, failed, missing = plan.check(out)
    assert (len(passed), failed, missing) == (len(sim.CASES), [], [])
    assert plan.main(["check", "--out", str(out)]) == 0

    wrong = next(case for case in sim.CASES if case.expected == sim.DENIED)
    _answer(out, "before", wrong, "allowed")                      # a template that is too permissive
    gone = next(case for case in sim.CASES if case.expected == sim.ALLOWED)
    (out / "results" / "before" / f"{gone.id}.json").unlink()
    after = next(case for case in sim.CASES if sim.PRINCIPALS[case.principal].role)
    _answer(out, "after", after, "explicitDeny" if after.expected == sim.DENIED else "allowed")
    passed, failed, missing = plan.check(out)
    assert any(wrong.id in line for line in failed) and f"before:{gone.id}" in missing
    assert f"after:{after.id}" in passed
    assert len([m for m in missing if m.startswith("after:")]) == sum(
        1 for case in sim.CASES if sim.PRINCIPALS[case.principal].role) - 1
    assert plan.main(["check", "--out", str(out)]) == 1


def test_check_with_no_answers_is_not_a_pass(plan, tmp_path):
    assert plan.main(["check", "--out", str(tmp_path)]) == 1


# --- readiness for live operations ---------------------------------------------------------
LIVE = AwsLabSettings(enabled=True, live_operations=True, allowed_accounts=(ACCOUNT,), allowed_regions=("us-east-1",),
                      profile="cal-d4", monitor_role_arn=p.role_arn(ACCOUNT, "cal-d4-monitor", "/cal-d4/"),
                      scenario_role_arn=p.role_arn(ACCOUNT, "cal-d4-scenario", "/cal-d4/"),
                      responder_role_arn=p.role_arn(ACCOUNT, "cal-d4-responder", "/cal-d4/"))


@pytest.fixture
def profile_dir(tmp_path):
    folder = tmp_path / "aws"
    folder.mkdir()
    (folder / "config").write_text("[profile cal-d4]\nregion = us-east-1\n", encoding="utf-8")
    (folder / "credentials").write_text(
        "[cal-d4]\naws_access_key_id = ASIAEXAMPLE\naws_secret_access_key = SECRETVALUE\n"
        "aws_session_token = TOKENVALUE\n", encoding="utf-8")
    for name in ("config", "credentials"):
        (folder / name).chmod(stat.S_IRUSR)
    yield folder
    for name in ("config", "credentials"):
        (folder / name).chmod(stat.S_IRUSR | stat.S_IWUSR)


def _environ(folder, **extra):
    return {"AWS_CONFIG_FILE": str(folder / "config"), "AWS_SHARED_CREDENTIALS_FILE": str(folder / "credentials"),
            "AWS_EC2_METADATA_DISABLED": "true", "HOME": str(folder), **extra}


class _FakeSession:
    """What boto3.Session(profile_name=...) reports: only its credential provider's method."""

    def __init__(self, method):
        self.method = method

    def get_credentials(self):
        return type("Credentials", (), {"method": self.method})() if self.method else None


FILE_SESSION = lambda profile: _FakeSession("shared-credentials-file")  # noqa: E731


@pytest.fixture(autouse=True)
def _no_system_boto_file(monkeypatch):
    """/etc/boto.cfg is outside the test's control: only the (temporary) home folder is checked."""
    monkeypatch.setattr(r, "LEGACY_BOTO_FILES", (("a boto configuration file in the home folder (~/.boto)",
                                                   "~/.boto"),))


def _by_name(checks):
    return {check.name: check for check in checks}


needs_posix_permissions = pytest.mark.skipif(
    os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="file-permission checks need a non-root POSIX user")


PROFILE_CASES = [
    ("", None, "AWS_LAB_PROFILE is not set"),
    ("missing", None, "'missing' is in neither"),
    ("cal-d4", "[profile cal-d4]\nregion = us-east-1\nrole_arn = arn:aws:iam::123456789012:role/x\n"
               "web_identity_token_file = /tokens/SECRETPATH\n", "sets web_identity_token_file"),
    ("cal-d4", "[profile cal-d4]\nregion = us-east-1\nrole_arn = arn:aws:iam::123456789012:role/x\n"
               "credential_source = Environment\n", "sets credential_source"),
    ("cal-d4", "[profile cal-d4]\nregion = us-east-1\nsource_profile = base\n"
               "[profile base]\nweb_identity_token_file = /tokens/SECRETPATH\n", "'base' sets web_identity_token_file"),
    ("cal-d4", "[profile cal-d4]\nregion = us-east-1\nsource_profile = base\n"
               "[profile base]\nsource_profile = cal-d4\n", "source_profile loop"),
]


@pytest.mark.parametrize("profile, config, message", PROFILE_CASES)
def test_profile_rules_are_the_same_in_readiness_and_the_client_factory(tmp_path, monkeypatch, profile, config,
                                                                        message):
    """One function decides for both; neither reads a value into its message or calls AWS."""
    import boto3

    from app.cloud_lab.aws import AwsAccessError, BotoAwsClients

    folder = tmp_path / "aws"
    folder.mkdir()
    (folder / "config").write_text(config or "[profile cal-d4]\nregion = us-east-1\n", encoding="utf-8")
    environ = _environ(folder)
    assert any(message in problem for problem in r.profile_problems(profile, environ))
    settings = AwsLabSettings(**{**LIVE.__dict__, "profile": profile})
    check = _by_name(r.readiness(settings, environ, boto3_version=lambda: r.PINNED_BOTO3, session_factory=FILE_SESSION))["AWS profile"]
    assert not check.ok and check.required and message in check.detail
    monkeypatch.setattr(boto3, "Session", lambda *a, **k: pytest.fail("no session may be created"))
    with pytest.raises(AwsAccessError) as info:
        BotoAwsClients(settings, environ=environ)
    assert message in str(info.value)
    for text in (check.detail, str(info.value)):
        for value in ("SECRETPATH", "Environment", ACCOUNT, "arn:", "us-east-1"):
            assert value not in text, value


def test_a_file_based_profile_passes_both(tmp_path):
    folder = tmp_path / "aws"
    folder.mkdir()
    (folder / "config").write_text("[profile cal-d4]\nregion = us-east-1\nrole_arn = arn:aws:iam::123456789012:role/x\n"
                                   "source_profile = base\n[profile base]\nregion = us-east-1\n", encoding="utf-8")
    (folder / "credentials").write_text("[base]\naws_access_key_id = ASIAEXAMPLE\naws_secret_access_key = S\n"
                                        "aws_session_token = T\n", encoding="utf-8")
    assert r.profile_problems("cal-d4", _environ(folder)) == []


# --- audit M1: no legacy or non-file credential source, in readiness and the client alike --------
def _file_profile(folder, config="[profile cal-d4]\nregion = us-east-1\n",
                  credentials="[cal-d4]\naws_access_key_id = ASIAEXAMPLE\naws_secret_access_key = S\n"
                              "aws_session_token = T\n"):
    folder.mkdir(exist_ok=True)
    (folder / "config").write_text(config, encoding="utf-8")
    (folder / "credentials").write_text(credentials, encoding="utf-8")
    return folder


@pytest.mark.parametrize("variable", ["AWS_CREDENTIAL_FILE", "BOTO_CONFIG"])
def test_legacy_credential_variables_are_refused(tmp_path, variable):
    environ = _environ(_file_profile(tmp_path / "aws"), **{variable: str(tmp_path / "SECRETPATH")})
    problems = r.credential_problems(environ)
    assert any(variable in problem for problem in problems)
    assert "SECRETPATH" not in " ".join(problems)


def test_a_boto_file_in_the_home_folder_is_refused(tmp_path):
    folder = _file_profile(tmp_path / "aws")
    assert r.credential_problems(_environ(folder)) == []
    (folder / ".boto").write_text("[Credentials]\n", encoding="utf-8")
    (problem,) = r.credential_problems(_environ(folder))
    assert "~/.boto" in problem and str(tmp_path) not in problem


def test_a_system_boto_file_is_refused(tmp_path, monkeypatch):
    system = tmp_path / "etc-boto.cfg"
    system.write_text("[Credentials]\n", encoding="utf-8")
    monkeypatch.setattr(r, "LEGACY_BOTO_FILES", (("a system boto configuration file (/etc/boto.cfg)", str(system)),))
    (problem,) = r.credential_problems(_environ(_file_profile(tmp_path / "aws")))
    assert "/etc/boto.cfg" in problem and str(tmp_path) not in problem


@pytest.mark.parametrize("key, value", [("credential_process", "/usr/bin/SECRETPATH --json"),
                                        ("sso_session", "corp"), ("sso_start_url", "https://SECRETPATH.invalid")])
def test_profiles_using_a_process_or_sso_are_refused(tmp_path, key, value):
    folder = _file_profile(tmp_path / "aws", config=f"[profile cal-d4]\nregion = us-east-1\n{key} = {value}\n")
    problems = r.profile_problems("cal-d4", _environ(folder))
    assert any(f"sets {key}" in problem for problem in problems)
    assert "SECRETPATH" not in " ".join(problems)


def test_a_chain_must_end_in_static_keys(tmp_path):
    folder = _file_profile(tmp_path / "aws", credentials="",
                           config="[profile cal-d4]\nregion = us-east-1\nsource_profile = base\n"
                                  "role_arn = arn:aws:iam::123456789012:role/x\n[profile base]\nregion = us-east-1\n")
    (problem,) = r.profile_problems("cal-d4", _environ(folder))
    assert "'base' holds no access key and names no source_profile" in problem
    folder = _file_profile(tmp_path / "aws2", credentials="", config="[profile cal-d4]\nregion = us-east-1\n")
    assert "holds no access key" in r.profile_problems("cal-d4", _environ(folder))[0]


@pytest.mark.parametrize("method, ok", [
    ("shared-credentials-file", True), ("config-file", True), ("assume-role", True),
    ("ec2-credentials-file", False), ("boto-config", False), ("sso", False), ("custom-process", False),
    ("env", False), ("iam-role", False), ("container-role", False), ("assume-role-with-web-identity", False),
    (None, False),
])
def test_only_profile_file_credential_providers_are_allowed(method, ok):
    assert (r.session_credential_problems(_FakeSession(method)) == []) is ok


@pytest.mark.parametrize("method", ["boto-config", "ec2-credentials-file", "sso", None])
def test_readiness_and_the_client_refuse_the_same_provider(tmp_path, monkeypatch, method):
    """The post-session check is the same function in both places, and runs before any AWS call."""
    import boto3

    from app.cloud_lab.aws import AwsAccessError, BotoAwsClients

    folder = _file_profile(tmp_path / "aws")
    environ = _environ(folder)
    check = _by_name(r.readiness(LIVE, environ, boto3_version=lambda: r.PINNED_BOTO3,
                                 session_factory=lambda profile: _FakeSession(method)))["AWS credential provider"]
    assert not check.ok and check.required
    made = []

    class _Session(_FakeSession):
        region_name = "us-east-1"

        def client(self, *args, **kwargs):   # any client would be the start of an AWS call
            made.append(args)
            raise AssertionError("no client may be created")

    monkeypatch.setattr(boto3, "Session", lambda profile_name=None, **kw: _Session(method))
    with pytest.raises(AwsAccessError, match="Refusing AWS access") as info:
        BotoAwsClients(LIVE, environ=environ)
    assert made == []
    expected = method or "no credentials"
    assert expected in str(info.value) and str(tmp_path) not in str(info.value)
    assert expected in check.detail


def test_readiness_checks_the_provider_only_with_the_process_environment(tmp_path):
    check = _by_name(r.readiness(LIVE, _environ(_file_profile(tmp_path / "aws")),
                                 boto3_version=lambda: r.PINNED_BOTO3))["AWS credential provider"]
    assert not check.ok and "only the process environment" in check.detail


def test_the_reported_fallback_is_closed_with_real_botocore(tmp_path, monkeypatch):
    """The reproduction from the audit, with real botocore and no network: a profile without
    keys plus AWS_CREDENTIAL_FILE or BOTO_CONFIG. Both guards now refuse it."""
    import socket

    import boto3

    def no_network(*args, **kwargs):
        raise AssertionError("network attempted")
    monkeypatch.setattr(socket.socket, "connect", no_network)
    folder = _file_profile(tmp_path / "aws", credentials="")
    (tmp_path / "legacy").write_text("AWSAccessKeyId=AKIADUMMYDUMMYDUMMY0\nAWSSecretKey=dummy\n", encoding="utf-8")
    (tmp_path / "boto.cfg").write_text("[Credentials]\naws_access_key_id = AKIADUMMYDUMMYDUMMY1\n"
                                       "aws_secret_access_key = dummy\n", encoding="utf-8")
    for name in [n for n in os.environ if n.startswith(("AWS_", "BOTO"))]:
        monkeypatch.delenv(name)
    for variable, path, method in (("AWS_CREDENTIAL_FILE", "legacy", "ec2-credentials-file"),
                                   ("BOTO_CONFIG", "boto.cfg", "boto-config")):
        environ = _environ(folder, **{variable: str(tmp_path / path)})
        for key, value in environ.items():
            monkeypatch.setenv(key, value)
        assert r.credential_problems(environ) and r.profile_problems("cal-d4", environ)
        session = boto3.Session(profile_name="cal-d4")
        assert session.get_credentials().method == method        # what botocore would have done
        assert r.session_credential_problems(session)            # and the post-session check refuses it
        monkeypatch.delenv(variable)
    # The supported setup: static short-lived keys in the credentials file.
    folder = _file_profile(tmp_path / "aws")
    for key, value in _environ(folder).items():
        monkeypatch.setenv(key, value)
    assert r.session_credential_problems(boto3.Session(profile_name="cal-d4")) == []


def test_the_default_settings_are_not_ready():
    checks = r.readiness(AwsLabSettings(), {}, boto3_version=lambda: None)
    assert not r.ready(checks)
    names = {check.name for check in checks if not check.ok and check.required}
    assert {"AWS_LAB_ENABLED", "AWS_LIVE_OPERATIONS", "credential sources", "boto3", "AWS config file"} <= names


@needs_posix_permissions
def test_a_complete_read_only_setup_is_ready(profile_dir):
    checks = r.readiness(LIVE, _environ(profile_dir), boto3_version=lambda: r.PINNED_BOTO3, session_factory=FILE_SESSION)
    failed = [(check.name, check.detail) for check in checks if not check.ok]
    assert r.ready(checks), failed
    assert failed == []


@needs_posix_permissions
@pytest.mark.parametrize("extra, failing", [
    ({"AWS_ACCESS_KEY_ID": "AKIAEXAMPLE"}, "credential sources"),
    ({"AWS_SECRET_ACCESS_KEY": "x"}, "credential sources"),
    ({"AWS_EC2_METADATA_DISABLED": "false"}, "credential sources"),
    ({"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/creds"}, "credential sources"),
    ({"AWS_CONFIG_FILE": "/nonexistent/config"}, "AWS config file"),
])
def test_unsafe_credential_setups_are_not_ready(profile_dir, extra, failing):
    checks = r.readiness(LIVE, _environ(profile_dir, **extra), boto3_version=lambda: r.PINNED_BOTO3, session_factory=FILE_SESSION)
    assert not r.ready(checks) and not _by_name(checks)[failing].ok


@needs_posix_permissions
def test_a_writable_profile_file_is_not_ready(profile_dir):
    (profile_dir / "config").chmod(stat.S_IRUSR | stat.S_IWUSR)
    checks = r.readiness(LIVE, _environ(profile_dir), boto3_version=lambda: r.PINNED_BOTO3, session_factory=FILE_SESSION)
    assert not _by_name(checks)["AWS config file read-only"].ok and not r.ready(checks)


@needs_posix_permissions
@pytest.mark.parametrize("settings, failing", [
    (AwsLabSettings(**{**LIVE.__dict__, "allowed_accounts": (ACCOUNT, "210987654321")}), "AWS_ALLOWED_ACCOUNTS"),
    (AwsLabSettings(**{**LIVE.__dict__, "responder_role_arn": ""}), "AWS_LAB_RESPONDER_ROLE_ARN"),
    (AwsLabSettings(**{**LIVE.__dict__, "profile": "someone-else"}), "AWS profile"),
])
def test_an_incomplete_scope_is_not_ready(profile_dir, settings, failing):
    checks = r.readiness(settings, _environ(profile_dir), boto3_version=lambda: r.PINNED_BOTO3, session_factory=FILE_SESSION)
    assert not _by_name(checks)[failing].ok and not r.ready(checks)


@needs_posix_permissions
def test_another_boto3_version_is_not_ready(profile_dir):
    checks = r.readiness(LIVE, _environ(profile_dir), boto3_version=lambda: "1.0.0", session_factory=FILE_SESSION)
    assert not _by_name(checks)["boto3"].ok and not r.ready(checks)


@needs_posix_permissions
def test_long_lived_keys_and_a_short_settle_time_are_warnings(profile_dir):
    (profile_dir / "credentials").chmod(stat.S_IRUSR | stat.S_IWUSR)
    (profile_dir / "credentials").write_text("[cal-d4]\naws_access_key_id = AKIAEXAMPLE\n"
                                             "aws_secret_access_key = SECRETVALUE\n", encoding="utf-8")
    (profile_dir / "credentials").chmod(stat.S_IRUSR)
    settings = AwsLabSettings(**{**LIVE.__dict__, "ownership_settle_seconds": 300})
    checks = _by_name(r.readiness(settings, _environ(profile_dir), boto3_version=lambda: r.PINNED_BOTO3, session_factory=FILE_SESSION))
    assert not checks["AWS profile short-lived credentials"].ok and not checks["AWS profile short-lived credentials"].required
    assert not checks["AWS_OWNERSHIP_SETTLE_SECONDS"].ok and not checks["AWS_OWNERSHIP_SETTLE_SECONDS"].required


@needs_posix_permissions
def test_the_readiness_report_never_prints_a_value(profile_dir, monkeypatch, capsys):
    for name, value in _environ(profile_dir, AWS_ACCESS_KEY_ID="AKIAEXAMPLELEAK").items():
        monkeypatch.setenv(name, value)
    for name, value in {"AWS_LAB_ENABLED": "true", "AWS_LIVE_OPERATIONS": "true", "AWS_ALLOWED_ACCOUNTS": ACCOUNT,
                        "AWS_ALLOWED_REGIONS": "us-east-1", "AWS_LAB_PROFILE": "cal-d4",
                        "AWS_LAB_MONITOR_ROLE_ARN": LIVE.monitor_role_arn,
                        "AWS_LAB_SCENARIO_ROLE_ARN": LIVE.scenario_role_arn,
                        "AWS_LAB_RESPONDER_ROLE_ARN": LIVE.responder_role_arn}.items():
        monkeypatch.setenv(name, value)
    assert r.main() == 1
    out = capsys.readouterr().out
    for secret in (ACCOUNT, "arn:", "AKIAEXAMPLELEAK", "ASIAEXAMPLE", "SECRETVALUE", "TOKENVALUE", str(profile_dir)):
        assert secret not in out, secret
    assert "NOT ready" in out and "AWS_ACCESS_KEY_ID is set" in out


def test_a_malformed_configuration_is_reported_not_raised(monkeypatch, capsys):
    monkeypatch.setenv("AWS_LIVE_OPERATIONS", "true")
    monkeypatch.delenv("AWS_LAB_ENABLED", raising=False)
    assert r.main() == 1
    assert "needs AWS_LAB_ENABLED" in capsys.readouterr().out


# --- build and Compose ------------------------------------------------------------------------
def test_the_aws_sdk_is_optional_and_pinned():
    pins = dict(line.split("==") for line in (ROOT / "backend" / "requirements-aws.txt").read_text().splitlines()
                if line and not line.startswith("#"))
    assert pins == {"boto3": r.PINNED_BOTO3, "botocore": r.PINNED_BOTO3}
    base = (ROOT / "backend" / "requirements.txt").read_text().lower()
    assert "boto" not in base
    dockerfile = (ROOT / "backend" / "Dockerfile").read_text()
    assert "ARG WITH_AWS=false" in dockerfile
    assert re.search(r"true\) pip install --no-cache-dir -r requirements-aws.txt", dockerfile)
    assert "*) echo" in dockerfile and "exit 1" in dockerfile   # any other value stops the build


def _compose(name):
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))


def test_the_default_compose_file_has_no_aws_access():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "AWS_" not in text and "WITH_AWS" not in text and ".aws" not in text


def test_the_aws_override_builds_its_own_image_and_never_pulls_it():
    base = _compose("docker-compose.yml")["services"]["backend"]
    aws = _compose("docker-compose.aws.yml")["services"]["backend"]
    assert "image" not in base                       # the default: cloudattacklab-backend, built without the SDK
    assert aws["image"] == "cloudattacklab-backend-aws" and aws["pull_policy"] == "build"
    assert "WITH_AWS" not in json.dumps(base)


def test_the_documentation_covers_the_final_audit_fixes():
    lab = (ROOT / "docs" / "aws-iam-lab.md").read_text(encoding="utf-8")
    checklist = (ROOT / "docs" / "aws-live-test-checklist.md").read_text(encoding="utf-8")
    for text in ("AWS_CREDENTIAL_FILE", "BOTO_CONFIG", "/etc/boto.cfg", "`shared-credentials-file`",   # M1
                 "never `none`",                                                                    # M2
                 "Ownership re-check after a lift", "ownership_recheck_pending",                     # M3
                 "run_superseded",                                                                  # L2
                 "ownership_not_established", "Ownership is decided **once**",                       # L3
                 "minute of the previous run's lift",                                             # L5
                 "Rollback needs the authorization to be active when it runs"):                      # L6
        assert text in lab, text
    assert "**still active**" in checklist and "D6a." in checklist and "credential_process" in checklist


def test_the_documentation_never_says_a_rollback_restores_the_marker():
    text = (ROOT / "docs" / "aws-iam-lab.md").read_text(encoding="utf-8")
    assert "| After rollback | allow | deny | deny |" in text
    assert "| After rollback | allow | allow" not in text
    assert "all 61 cases" in text and "the 49" in text and "other 12" in text


def test_the_aws_override_is_opt_in_off_by_default_and_read_only():
    backend = _compose("docker-compose.aws.yml")["services"]["backend"]
    assert set(_compose("docker-compose.aws.yml")["services"]) == {"backend"}
    assert backend["build"]["args"] == {"WITH_AWS": "true"}
    env = backend["environment"]
    assert env["AWS_LAB_ENABLED"] == "${AWS_LAB_ENABLED:-false}"
    assert env["AWS_LIVE_OPERATIONS"] == "${AWS_LIVE_OPERATIONS:-false}"
    assert env["AWS_EC2_METADATA_DISABLED"] == "true"
    assert env["AWS_CONFIG_FILE"].startswith("/run/aws/") and env["AWS_SHARED_CREDENTIALS_FILE"].startswith("/run/aws/")
    for name in r.STATIC_CREDENTIAL_VARIABLES + r.FORBIDDEN_SOURCE_VARIABLES + ("AWS_PROFILE",):
        assert name not in env, name
    (mount,) = backend["volumes"]
    assert mount["type"] == "bind" and mount["target"] == "/run/aws" and mount["read_only"] is True
    assert mount["bind"]["create_host_path"] is False
    assert mount["source"].startswith("${AWS_LAB_CONFIG_DIR:?")   # no default folder: it must be named
    assert "ports" not in backend and "network_mode" not in backend and "privileged" not in backend


def test_the_example_environment_keeps_aws_off_and_holds_no_credential():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    section = text[text.index("# --- AWS IAM lab"):]
    assert all(line.startswith("#") for line in section.splitlines() if line.strip())
    assert "AWS_ACCESS_KEY_ID" not in text and "AWS_SECRET_ACCESS_KEY" not in text
    assert not re.search(r"\d{12}", section) and "AKIA" not in text and "ASIA" not in text


def test_the_readiness_tool_and_the_client_factory_share_one_rule():
    import inspect

    from app.cloud_lab import aws

    assert "credential_problems" in inspect.getsource(aws.BotoAwsClients.__init__)
    assert sys.modules["app.cloud_lab.readiness"].credential_problems is r.credential_problems
    assert c.IAM_CLOUDTRAIL_REGION == "us-east-1"
