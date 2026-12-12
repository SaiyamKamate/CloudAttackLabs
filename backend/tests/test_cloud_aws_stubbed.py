"""D4 phase 3: the AWS layer against real botocore clients with botocore Stubber.

No request leaves the process: every client is stubbed, credentials are dummies, and
the AWS config and credentials files point at paths that do not exist, so no profile,
SSO cache or instance metadata is ever read. Fixtures are sanitized (documentation ids).
"""
import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

botocore = pytest.importorskip("botocore")
from botocore.stub import ANY, Stubber  # noqa: E402
import botocore.session  # noqa: E402

from app.cloud_lab import constants as c  # noqa: E402
from app.cloud_lab import iam_lab, probes  # noqa: E402
from app.cloud_lab import policies as p  # noqa: E402
from app.cloud_lab.aws import AwsAccessError, BotoAwsClients, CallerIdentity, LabRoleClients  # noqa: E402
from app.config import AwsLabSettings  # noqa: E402
from app.telemetry.cloudtrail import CloudTrailSource, normalize_cloudtrail  # noqa: E402
from app.telemetry.normalize import RunContext  # noqa: E402
from app.telemetry.source import TelemetrySourceError  # noqa: E402

ACCOUNT = "123456789012"
FIXTURES = Path(__file__).parent / "fixtures" / "cloudtrail"
T0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
ROLE = {r: f"arn:aws:iam::{ACCOUNT}:role/cal-d4/cal-d4-{r}" for r in ("monitor", "scenario", "responder")}


@pytest.fixture(autouse=True)
def no_aws_environment(monkeypatch, tmp_path):
    for name in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                 "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


def client(service, region="us-east-1"):
    session = botocore.session.get_session()
    return session.create_client(service, region_name=region, aws_access_key_id="testing",
                                 aws_secret_access_key="testing", aws_session_token="testing")


def denied(stub, method, code="AccessDenied"):
    stub.add_client_error(method, service_error_code=code, http_status_code=403,
                          service_message=f"User: arn:aws:sts::{ACCOUNT}:assumed-role/cal-d4-lab/x is not authorized")


def creds():
    return {"Credentials": {"AccessKeyId": "ASIAIOSFODNN7EXAMPLE", "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/EXAMPLEKEY",
                            "SessionToken": "FwoGZXIvYXdzEXAMPLE", "Expiration": T0 + timedelta(hours=1)},
            "AssumedRoleUser": {"AssumedRoleId": "AROAEXAMPLE:s", "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/x/s"}}


# --- probes ------------------------------------------------------------------------------
def test_probes_record_only_the_outcome():
    iam, s3 = client("iam"), client("s3")
    with Stubber(iam) as iam_stub, Stubber(s3) as s3_stub:
        iam_stub.add_response("get_role", {"Role": {
            "Path": c.ROLE_PATH, "RoleName": c.ROLE_NAME, "RoleId": "AROAEXAMPLELABROLE01",
            "Arn": p.role_arn(ACCOUNT), "CreateDate": T0}}, {"RoleName": c.ROLE_NAME})
        denied(iam_stub, "list_role_policies")
        denied(s3_stub, "list_buckets")
        result = probes.run_probes(LabRoleClients(iam=iam, s3=s3))
        iam_stub.assert_no_pending_responses()
        s3_stub.assert_no_pending_responses()
    assert result == probes.BASELINE
    assert ACCOUNT not in json.dumps(result)


def test_an_unexpected_probe_error_is_reported_not_guessed():
    iam, s3 = client("iam"), client("s3")
    with Stubber(iam) as iam_stub, Stubber(s3) as s3_stub:
        iam_stub.add_client_error("get_role", service_error_code="Throttling", http_status_code=400)
        iam_stub.add_response("list_role_policies", {"PolicyNames": ["cal-d4-marker"], "IsTruncated": False})
        denied(s3_stub, "list_buckets", "AllAccessDisabled")
        result = probes.run_probes(LabRoleClients(iam=iam, s3=s3))
    assert result == {"P1": "error:Throttling", "P2": "allow", "P3": "deny"}


# --- pre-flight through the IAM API's real response shapes --------------------------------------
def encoded(document):
    """IAM returns policy documents URL-encoded; botocore decodes them."""
    return urllib.parse.quote(json.dumps(document))


def stub_role(stub, *, inline=(), attached=None, baseline=None):
    attached = attached if attached is not None else [(c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT))]
    stub.add_response("get_role", {"Role": {
        "Path": c.ROLE_PATH, "RoleName": c.ROLE_NAME, "RoleId": "AROAEXAMPLELABROLE01", "Arn": p.role_arn(ACCOUNT),
        "CreateDate": T0, "PermissionsBoundary": {"PermissionsBoundaryType": "Policy",
                                                  "PermissionsBoundaryArn": p.boundary_arn(ACCOUNT)}}},
        {"RoleName": c.ROLE_NAME})
    stub.add_response("list_role_tags", {"Tags": [{"Key": c.LAB_TAG_KEY, "Value": c.LAB_TAG_VALUE}],
                                         "IsTruncated": False}, {"RoleName": c.ROLE_NAME})
    stub.add_response("list_role_policies", {"PolicyNames": list(inline), "IsTruncated": False},
                      {"RoleName": c.ROLE_NAME})
    stub.add_response("list_attached_role_policies", {"AttachedPolicies": [
        {"PolicyName": n, "PolicyArn": a} for n, a in attached], "IsTruncated": False}, {"RoleName": c.ROLE_NAME})
    for arn, document in ((p.boundary_arn(ACCOUNT), p.boundary_document(ACCOUNT)),
                          (p.baseline_arn(ACCOUNT), baseline or p.baseline_document(ACCOUNT))):
        if arn == p.baseline_arn(ACCOUNT) and all(a != arn for _, a in attached):
            continue
        stub.add_response("get_policy", {"Policy": {"PolicyName": arn.rsplit("/", 1)[-1], "DefaultVersionId": "v1",
                                                    "Arn": arn}}, {"PolicyArn": arn})
        stub.add_response("get_policy_version", {"PolicyVersion": {"Document": encoded(document), "VersionId": "v1",
                                                                   "IsDefaultVersion": True}},
                          {"PolicyArn": arn, "VersionId": "v1"})


def test_preflight_passes_on_the_real_response_shapes():
    iam = client("iam")
    with Stubber(iam) as stub:
        stub_role(stub)
        checks = iam_lab.preflight(iam, ACCOUNT)
        stub.assert_no_pending_responses()
    assert all(check.passed for check in checks), checks


def test_preflight_catches_a_changed_baseline_document():
    iam = client("iam")
    changed = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}
    with Stubber(iam) as stub:
        stub_role(stub, baseline=changed)
        checks = iam_lab.preflight(iam, ACCOUNT)
    assert {ch.name for ch in checks if not ch.passed} == {"baseline"}


def test_preflight_catches_an_extra_attached_policy_and_an_inline_one():
    iam = client("iam")
    with Stubber(iam) as stub:
        stub_role(stub, inline=["something"], attached=[(c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT)),
                                                        ("ReadOnlyAccess", "arn:aws:iam::aws:policy/ReadOnlyAccess")])
        checks = iam_lab.preflight(iam, ACCOUNT)
    assert {ch.name for ch in checks if not ch.passed} == {"only_baseline_attached", "no_inline_policies"}


def test_marker_write_sends_only_the_fixed_name_and_document():
    writer, reader = client("iam"), client("iam")
    with Stubber(writer) as w, Stubber(reader) as r:
        stub_role(r)
        w.add_response("put_role_policy", {}, {"RoleName": c.ROLE_NAME, "PolicyName": c.MARKER_POLICY_NAME,
                                               "PolicyDocument": json.dumps(p.marker_document(ACCOUNT))})
        stub_role(r, inline=[c.MARKER_POLICY_NAME])
        r.add_response("get_role_policy", {"RoleName": c.ROLE_NAME, "PolicyName": c.MARKER_POLICY_NAME,
                                           "PolicyDocument": encoded(p.marker_document(ACCOUNT))},
                       {"RoleName": c.ROLE_NAME, "PolicyName": c.MARKER_POLICY_NAME})
        result = iam_lab.write_marker(writer, reader, ACCOUNT)
        w.assert_no_pending_responses()
        r.assert_no_pending_responses()
    assert result.ok and result.state["baseline_ok"] and result.state["marker_ok"]


# --- CloudTrail through LookupEvents' real shape -----------------------------------------------
def lookup_item(path):
    detail = json.loads(path.read_text(encoding="utf-8"))
    return {"EventId": detail["eventID"], "EventName": detail["eventName"], "ReadOnly": "false",
            "AccessKeyId": "ASIAIOSFODNN7EXAMPLE", "EventTime": T0, "EventSource": detail["eventSource"],
            "Username": "cal-d4-scenario-1a2b3c4d", "Resources": [], "CloudTrailEvent": json.dumps(detail)}


def test_cloudtrail_source_and_normalizer_on_sanitized_fixtures():
    trail = client("cloudtrail")
    now = T0 + timedelta(minutes=20)
    with Stubber(trail) as stub:
        stub.add_response("lookup_events", {
            "Events": [lookup_item(FIXTURES / "attach_quarantine_by_responder.json")], "NextToken": "page-2"},
            {"LookupAttributes": [{"AttributeKey": "EventSource", "AttributeValue": "iam.amazonaws.com"}],
             "StartTime": T0, "EndTime": now, "MaxResults": 50})
        stub.add_response("lookup_events", {"Events": [lookup_item(FIXTURES / "put_role_policy_marker.json")]},
                          {"LookupAttributes": ANY, "StartTime": T0, "EndTime": now, "MaxResults": 50,
                           "NextToken": "page-2"})
        lines = CloudTrailSource(trail, ACCOUNT, sleep=lambda s: None, clock=lambda: now).collect(since=T0)
        stub.assert_no_pending_responses()
    records = [json.loads(line) for line in lines]
    assert [r["event_name"] for r in records] == ["PutRolePolicy", "AttachRolePolicy"]  # oldest first
    for value in (ACCOUNT, "arn:", "203.0.113", "ASIA", "Boto3", "1a2b3c4d", "policyDocument"):
        assert value not in "".join(lines), value
    ctx = RunContext(run_id=__import__("uuid").uuid4(), lab_id=None, scenario_id="iam_policy_modification",
                     started_at=T0)
    events = [normalize_cloudtrail(r, ctx) for r in records]
    assert events[1] is None  # the responder's own quarantine is bookkeeping
    assert (events[0].actor, events[0].action, events[0].resource) == (
        "cal-d4-scenario", "iam:PutRolePolicy", "iam-role:cal-d4-lab")


def test_cloudtrail_error_from_aws_is_sanitized():
    trail = client("cloudtrail")
    with Stubber(trail) as stub:
        denied(stub, "lookup_events", "AccessDeniedException")
        with pytest.raises(TelemetrySourceError) as info:
            CloudTrailSource(trail, ACCOUNT, sleep=lambda s: None, clock=lambda: T0).collect(since=T0)
    assert "AccessDeniedException" in str(info.value) and ACCOUNT not in str(info.value)


# --- the real client factory ------------------------------------------------------------
@pytest.fixture(autouse=True)
def _profile_only_credentials(no_aws_environment, monkeypatch, tmp_path):
    """What docker-compose.aws.yml sets: no environment credentials, no instance role, and
    the profile files of one folder holding the cal-d4 profile."""
    from app.cloud_lab.readiness import FORBIDDEN_SOURCE_VARIABLES, STATIC_CREDENTIAL_VARIABLES

    for name in STATIC_CREDENTIAL_VARIABLES + FORBIDDEN_SOURCE_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    (tmp_path / "config").write_text("[profile cal-d4]\nregion = us-east-1\n", encoding="utf-8")
    (tmp_path / "credentials").write_text("[cal-d4]\naws_access_key_id = ASIAEXAMPLEDUMMY0000\n"
                                          "aws_secret_access_key = DUMMY\naws_session_token = DUMMY\n", encoding="utf-8")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("HOME", str(tmp_path))   # no ~/.boto here
    monkeypatch.setattr("app.cloud_lab.readiness.LEGACY_BOTO_FILES",
                        (("a boto configuration file in the home folder (~/.boto)", "~/.boto"),))


@pytest.mark.parametrize("profile, config, message", [
    ("", None, "AWS_LAB_PROFILE is not set"),
    ("someone-else", None, "'someone-else' is in neither"),
    ("cal-d4", "[profile cal-d4]\nrole_arn = arn:aws:iam::123456789012:role/x\n"
               "web_identity_token_file = /var/run/secrets/token-SECRETPATH\n", "sets web_identity_token_file"),
    ("cal-d4", "[profile cal-d4]\nrole_arn = arn:aws:iam::123456789012:role/x\n"
               "credential_source = Ec2InstanceMetadata\n", "sets credential_source"),
    ("cal-d4", "[profile cal-d4]\nrole_arn = arn:aws:iam::123456789012:role/x\nsource_profile = base\n"
               "[profile base]\ncredential_source = EcsContainer\n", "'base' sets credential_source"),
])
def test_real_clients_refuse_a_profile_that_is_unset_missing_or_not_file_based(
        monkeypatch, tmp_path, profile, config, message):
    import boto3

    if config is not None:
        (tmp_path / "config").write_text(config, encoding="utf-8")
    monkeypatch.setattr(boto3, "Session", lambda *a, **k: pytest.fail("no session may be created"))
    with pytest.raises(AwsAccessError, match="Refusing AWS access") as info:
        BotoAwsClients(aws(profile=profile))
    text = str(info.value)
    assert message in text
    for value in ("SECRETPATH", "Ec2InstanceMetadata", "EcsContainer", ACCOUNT, "arn:"):
        assert value not in text, value


@pytest.mark.parametrize("variable, value", [
    ("AWS_ACCESS_KEY_ID", "AKIAEXAMPLEEXAMPLE00"), ("AWS_SESSION_TOKEN", "token"),
    ("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.2/creds"),
    ("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/token"), ("AWS_EC2_METADATA_DISABLED", "false"),
])
def test_real_clients_refuse_credentials_from_anywhere_but_the_profile(monkeypatch, variable, value):
    import boto3

    monkeypatch.setenv(variable, value)
    monkeypatch.setattr(boto3, "Session", lambda *a, **k: pytest.fail("no session may be created"))
    with pytest.raises(AwsAccessError, match="Refusing AWS access") as info:
        BotoAwsClients(aws())
    assert variable in str(info.value) and value not in str(info.value)


def aws(**overrides):
    values = dict(enabled=True, live_operations=True, allowed_accounts=(ACCOUNT,), allowed_regions=("us-east-1",),
                  profile="cal-d4", monitor_role_arn=ROLE["monitor"], scenario_role_arn=ROLE["scenario"],
                  responder_role_arn=ROLE["responder"])
    values.update(overrides)
    return AwsLabSettings(**values)


@pytest.mark.parametrize("overrides, message", [
    ({"live_operations": False}, "switched off"),
    ({"enabled": False, "live_operations": False}, "switched off"),
    ({"scenario_role_arn": ""}, "AWS_LAB_SCENARIO_ROLE_ARN"),
])
def test_real_clients_refuse_without_live_operations_or_roles(overrides, message):
    with pytest.raises(AwsAccessError, match=message):
        BotoAwsClients(aws(**overrides))


class StubbedBoto3:
    """Stands in for the boto3 module: sessions whose clients are stubbed botocore clients."""

    def __init__(self, region="us-east-1", method="shared-credentials-file"):
        self.region = region
        self.method = method   # the credential provider botocore would report for the profile
        self.clients = []  # (service, client, stubber, session credentials)
        self.plan = {}     # service -> list of callables(stubber) to add responses

    def Session(self, profile_name=None, aws_access_key_id=None, aws_secret_access_key=None,
                aws_session_token=None, region_name=None):
        outer = self

        chosen_region = region_name if region_name else outer.region
        is_assumed = aws_access_key_id is not None

        class _Session:
            region_name = chosen_region
            assumed = is_assumed

            def get_credentials(self):
                return type("Credentials", (), {"method": outer.method})() if outer.method else None

            def client(self, service, region_name=None, config=None):
                made = client(service, region_name or self.region_name)
                stub = Stubber(made)
                for add in outer.plan.get(service, []).pop(0) if outer.plan.get(service) else []:
                    add(stub)
                stub.activate()
                outer.clients.append((service, made, stub, self.assumed))
                return made
        return _Session()


def test_identity_reports_account_region_and_role_from_sts(monkeypatch):
    import boto3

    fake = StubbedBoto3(region="us-east-1")
    monkeypatch.setattr(boto3, "Session", fake.Session)
    fake.plan["sts"] = [
        [lambda s: s.add_response("assume_role", creds(), {"RoleArn": ROLE["monitor"], "RoleSessionName": ANY,
                                                           "DurationSeconds": 3600})],
        [lambda s: s.add_response("get_caller_identity", {
            "Account": ACCOUNT, "UserId": "AROAEXAMPLE:cal-d4-monitor-1",
            "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/cal-d4-monitor/cal-d4-monitor-1"})],
    ]
    identity = BotoAwsClients(aws()).identity()
    assert identity == CallerIdentity(account=ACCOUNT, session_region="us-east-1", role_name="cal-d4-monitor")
    assert [(service, assumed) for service, _, _, assumed in fake.clients] == [("sts", False), ("sts", True)]
    assert all(not stub._queue for _, _, stub, _ in fake.clients)


def test_assume_role_failure_never_shows_the_aws_message(monkeypatch):
    import boto3

    fake = StubbedBoto3()
    monkeypatch.setattr(boto3, "Session", fake.Session)
    fake.plan["sts"] = [[lambda s: denied(s, "assume_role")]]
    with pytest.raises(AwsAccessError) as info:
        BotoAwsClients(aws()).identity()
    assert info.value.code == "AccessDenied" and ACCOUNT not in str(info.value) and "arn:" not in str(info.value)


def test_a_profile_without_region_is_refused(monkeypatch):
    import boto3

    fake = StubbedBoto3(region=None)
    monkeypatch.setattr(boto3, "Session", fake.Session)
    with pytest.raises(AwsAccessError, match="names no region"):
        BotoAwsClients(aws())


def test_probe_sessions_use_the_lab_roles_trusted_session_name(monkeypatch):
    import boto3

    fake = StubbedBoto3()
    monkeypatch.setattr(boto3, "Session", fake.Session)
    names = []

    def capture(stub):
        stub.add_response("assume_role", creds(), {"RoleArn": p.role_arn(ACCOUNT), "RoleSessionName": ANY,
                                                   "DurationSeconds": 900})
        stub.client.meta.events.register("provide-client-params.sts.AssumeRole",
                                         lambda params, **kw: names.append(params["RoleSessionName"]))

    monitor = lambda s: s.add_response("assume_role", creds(), {"RoleArn": ROLE["monitor"], "RoleSessionName": ANY,  # noqa: E731
                                                                "DurationSeconds": 3600})
    who = lambda s: s.add_response("get_caller_identity", {  # noqa: E731
        "Account": ACCOUNT, "UserId": "x", "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/cal-d4-monitor/s"})
    fake.plan["sts"] = [[monitor], [who], [capture]]
    lab = BotoAwsClients(aws()).lab_role()
    assert isinstance(lab, LabRoleClients)
    assert len(names) == 1 and names[0].startswith("cal-d4-probe-")


# --- two regions: the lab region and the CloudTrail lookup region -------------------------------
def _monitor_identity_plan(fake):
    fake.plan["sts"] = [
        [lambda s: s.add_response("assume_role", creds(), {"RoleArn": ROLE["monitor"], "RoleSessionName": ANY,
                                                           "DurationSeconds": 3600})],
        [lambda s: s.add_response("get_caller_identity", {
            "Account": ACCOUNT, "UserId": "AROAEXAMPLE:cal-d4-monitor-1",
            "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/cal-d4-monitor/cal-d4-monitor-1"})],
    ]


def test_lab_region_is_the_session_region_and_cloudtrail_stays_in_us_east_1(monkeypatch):
    import boto3

    fake = StubbedBoto3(region="eu-west-1")
    monkeypatch.setattr(boto3, "Session", fake.Session)
    _monitor_identity_plan(fake)
    clients = BotoAwsClients(aws(allowed_regions=("eu-west-1",)))
    identity = clients.identity()
    assert identity.session_region == "eu-west-1"          # compared with the authorization
    trail = clients.cloudtrail()
    assert trail.meta.region_name == "us-east-1"            # where IAM's events are
    # IAM itself has no region: botocore sends it to the global endpoint whatever the session's.
    assert clients.iam("monitor").meta.region_name == "aws-global"
    sts_regions = [made.meta.region_name for service, made, _, _ in fake.clients if service == "sts"]
    assert sts_regions == ["eu-west-1", "eu-west-1"]


@pytest.mark.parametrize("session_region, allowed", [("eu-west-1", ("us-east-1",)), ("us-east-1", ())])
def test_a_session_region_outside_the_allow_list_is_refused(monkeypatch, session_region, allowed):
    import boto3

    fake = StubbedBoto3(region=session_region)
    monkeypatch.setattr(boto3, "Session", fake.Session)
    with pytest.raises(AwsAccessError, match="not in AWS_ALLOWED_REGIONS"):
        BotoAwsClients(aws(allowed_regions=allowed))
    assert fake.clients == []  # refused before any AWS client exists


def test_iam_event_is_found_in_us_east_1_for_a_lab_in_another_region():
    """The lab is authorized for eu-west-1; its IAM change is in us-east-1's Event history,
    recorded with awsRegion us-east-1, and the normalized event says so."""
    trail = client("cloudtrail", region="us-east-1")
    now = T0 + timedelta(minutes=20)
    with Stubber(trail) as stub:
        stub.add_response("lookup_events", {"Events": [lookup_item(FIXTURES / "put_role_policy_marker.json")]},
                          {"LookupAttributes": ANY, "StartTime": T0, "EndTime": now, "MaxResults": 50})
        lines = CloudTrailSource(trail, ACCOUNT, sleep=lambda s: None, clock=lambda: now).collect(since=T0)
        stub.assert_no_pending_responses()
    (record,) = [json.loads(line) for line in lines]
    assert record["aws_region"] == "us-east-1"
    ctx = RunContext(run_id=__import__("uuid").uuid4(), lab_id=None, scenario_id="iam_policy_modification",
                     started_at=T0)
    assert normalize_cloudtrail(record, ctx).region == "us-east-1"


def test_a_cloudtrail_client_for_the_lab_region_is_never_called():
    trail = client("cloudtrail", region="eu-west-1")
    with Stubber(trail) as stub:  # no responses: any request would fail the test
        with pytest.raises(TelemetrySourceError, match="looked up in us-east-1"):
            CloudTrailSource(trail, ACCOUNT, sleep=lambda s: None, clock=lambda: T0).collect(since=T0)
        stub.assert_no_pending_responses()


# --- phase 4: the quarantine response's IAM requests ------------------------------------------
class _ResponseClients:
    """AwsClients for the adapter: one stubbed IAM client per platform role, no lab role."""

    def __init__(self, monitor, responder):
        self._iam = {"monitor": monitor, "responder": responder}

    def iam(self, role):
        return self._iam[role]  # KeyError for the scenario role: the response never uses it

    def lab_role(self):
        raise AssertionError("not used by these steps")


def _response_ctx(monitor, responder):
    from app.response.adapters import ActionContext
    from app.response.aws_adapter import AwsActionContext

    aws = AwsActionContext(clients=_ResponseClients(monitor, responder), account=ACCOUNT,
                           authorization_id="a", sleep=lambda seconds: None)
    return ActionContext(lab_id="l", lab_name=c.LAB_NAME, target_name=c.LAB_TARGET, registered=False, aws=aws)


def _stub_marker(stub, *, quarantined):
    attached = [(c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT))]
    if quarantined:
        attached.append((c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN))
    stub_role(stub, inline=[c.MARKER_POLICY_NAME], attached=attached)
    stub.add_response("get_role_policy", {"RoleName": c.ROLE_NAME, "PolicyName": c.MARKER_POLICY_NAME,
                                          "PolicyDocument": encoded(p.marker_document(ACCOUNT))},
                      {"RoleName": c.ROLE_NAME, "PolicyName": c.MARKER_POLICY_NAME})


def test_the_quarantine_attaches_exactly_awsdenyall_to_the_lab_role_as_the_responder():
    from app.response.aws_adapter import AwsIamQuarantineAdapter
    from app.response.catalog import get_spec

    monitor, responder = client("iam"), client("iam")
    with Stubber(monitor) as m, Stubber(responder) as r:
        _stub_marker(m, quarantined=False)   # validate
        _stub_marker(m, quarantined=False)   # execute re-reads before the write
        r.add_response("attach_role_policy", {"ResponseMetadata": {"RequestId": "req-attach-1"}},
                       {"RoleName": c.ROLE_NAME, "PolicyArn": p.QUARANTINE_ARN})
        adapter, ctx = AwsIamQuarantineAdapter(), _response_ctx(monitor, responder)
        adapter.validate(get_spec("quarantine_iam_role"), {}, ctx)
        sent = adapter.execute(get_spec("quarantine_iam_role"), {}, ctx)
        m.assert_no_pending_responses()
        r.assert_no_pending_responses()
    assert {k: sent[k] for k in ("request", "principal", "role", "policy", "request_id")} == {
        "request": "iam:AttachRolePolicy", "principal": "cal-d4-responder", "role": "/cal-d4/cal-d4-lab",
        "policy": "AWSDenyAll", "request_id": "req-attach-1"}
    assert "not yet established" in sent["ownership"]   # a successful call is not proof of ownership
    assert ACCOUNT not in json.dumps(sent) and "arn:" not in json.dumps(sent)


OWNED_DECISION = {"preexisting": False, "keep": False, "cause": None, "basis": "owned (test)",
                  "ownership": {"verdict": "owned", "reason": "owned (test)"}}


@pytest.mark.parametrize("before", [False, True])
def test_the_rollback_deletes_exactly_the_marker_first_and_detaches_nothing_it_cannot_prove(before):
    """The rollback's first IAM write is DeleteRolePolicy of cal-d4-marker as the responder,
    whatever the pre-state; when the marker's absence cannot then be proven (here the next
    read fails), nothing else is written: AWSDenyAll is never detached and a person decides."""
    from app.response.aws_adapter import AwsIamQuarantineAdapter, RollbackFailed
    from app.response.catalog import get_spec

    monitor, responder = client("iam"), client("iam")
    with Stubber(monitor), Stubber(responder) as r:
        _stub_marker(r, quarantined=True)
        r.add_response("delete_role_policy", {}, {"RoleName": c.ROLE_NAME, "PolicyName": c.MARKER_POLICY_NAME})
        # nothing more is queued: a detach (or any other call) would fail the Stubber
        ctx = _response_ctx(monitor, responder)
        ctx.aws.ownership = lambda: dict(OWNED_DECISION)   # ownership is established: the rollback may proceed
        with pytest.raises(RollbackFailed) as caught:
            AwsIamQuarantineAdapter().rollback(get_spec("quarantine_iam_role"), {}, {"quarantine_attached": before},
                                               ctx)
        r.assert_no_pending_responses()
    result = caught.value.result
    assert result["requires_manual"] is True and result["stage"] == "aws_error"
    assert "detached" not in json.dumps(result["steps"])
    assert ACCOUNT not in str(caught.value) and "arn:" not in str(caught.value)


def test_an_attach_error_from_aws_is_reported_without_its_message():
    from app.response.aws_adapter import AwsIamQuarantineAdapter
    from app.response.catalog import get_spec

    monitor, responder = client("iam"), client("iam")
    with Stubber(monitor) as m, Stubber(responder) as r:
        _stub_marker(m, quarantined=False)
        denied(r, "attach_role_policy")
        with pytest.raises(RuntimeError) as caught:
            AwsIamQuarantineAdapter().execute(get_spec("quarantine_iam_role"), {}, _response_ctx(monitor, responder))
    assert "AccessDenied" in str(caught.value) and ACCOUNT not in str(caught.value)
    assert "arn:" not in str(caught.value)
