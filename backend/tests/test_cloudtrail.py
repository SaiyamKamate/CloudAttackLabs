"""D4 phase 2: CloudTrail source, minimization, normalizer and the IAM detection rule.

No AWS call: a fake CloudTrail client returns LookupEvents pages. Identifiers are
AWS's documentation examples; nothing here is from a real account.
"""
import json
from types import SimpleNamespace
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.detection.checks import RuleCheck
from app.detection.engine import _evaluate
from app.detection.rules import load_rule, load_rules
from app.models import Event, Lab, ScenarioRun
from app.schemas.event import SCHEMA_VERSION, NormalizedEvent
from app.telemetry.cloudtrail import CloudTrailSource, minimize, normalize_cloudtrail
from app.telemetry.ingest import TelemetryIngestor
from app.telemetry.normalize import RunContext
from app.telemetry.source import TelemetrySourceError

ROOT = Path(__file__).resolve().parents[2]
ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"
T0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
SESSION = "alice@example.com"      # an SSO session name: personal, never kept
SOURCE_IP = "203.0.113.7"
ACCESS_KEY = "ASIAIOSFODNN7EXAMPLE"
USER_AGENT = "Boto3/1.35.0 md/Botocore#1.35.0 Mozilla/5.0"


def assumed(role, account=ACCOUNT):
    return {
        "type": "AssumedRole",
        "principalId": "AROAEXAMPLEID:" + SESSION,
        "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{SESSION}",
        "accountId": account,
        "accessKeyId": ACCESS_KEY,
        "sessionContext": {"sessionIssuer": {
            "type": "Role", "principalId": "AROAEXAMPLEID", "arn": f"arn:aws:iam::{account}:role/cal-d4/{role}",
            "accountId": account, "userName": role}},
    }


def ct_event(name="PutRolePolicy", *, role="cal-d4-scenario", params=None, error=None, when=T0, account=ACCOUNT,
             event_id=None, read_only=False, source="iam.amazonaws.com", identity=None):
    params = params if params is not None else {
        "roleName": "cal-d4-lab", "policyName": "cal-d4-marker",
        "policyDocument": json.dumps({"Statement": [{"Resource": f"arn:aws:iam::{account}:role/cal-d4/cal-d4-lab"}]})}
    detail = {
        "eventVersion": "1.09", "userIdentity": identity or assumed(role, account),
        "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": source, "eventName": name,
        "awsRegion": "us-east-1", "sourceIPAddress": SOURCE_IP, "userAgent": USER_AGENT,
        "requestParameters": params, "responseElements": None, "requestID": str(uuid.uuid4()),
        "eventID": event_id or str(uuid.uuid4()), "readOnly": read_only, "eventType": "AwsApiCall",
        "managementEvent": True, "recipientAccountId": account, "eventCategory": "Management",
    }
    if error:
        detail["errorCode"] = error
        detail["errorMessage"] = f"User: arn:aws:sts::{account}:assumed-role/{role}/{SESSION} is not authorized"
    return detail


def item(detail):
    """One LookupEvents entry, as boto3 returns it."""
    return {"EventId": detail["eventID"], "EventName": detail["eventName"], "ReadOnly": "false",
            "AccessKeyId": ACCESS_KEY, "EventTime": T0, "EventSource": detail["eventSource"],
            "Username": SESSION, "CloudTrailEvent": json.dumps(detail)}


class AwsError(Exception):
    def __init__(self, code, message="arn:aws:iam::123456789012:role/secret-name"):
        super().__init__(message)
        self.response = {"Error": {"Code": code, "Message": message}}


class FakeCloudTrail:
    def __init__(self, pages=None, region="us-east-1"):
        self.meta = SimpleNamespace(region_name=region)  # as a boto3 client reports its region
        self.pages = pages if pages is not None else [[]]
        self.calls = []
        self.errors = []

    def lookup_events(self, **kwargs):
        self.calls.append(kwargs)
        if self.errors:
            raise self.errors.pop(0)
        index = 0
        if "NextToken" in kwargs:
            index = int(kwargs["NextToken"])
        response = {"Events": [item(d) for d in self.pages[index]]}
        if index + 1 < len(self.pages):
            response["NextToken"] = str(index + 1)
        return response


def source(pages=None, **kwargs):
    sleeps = []
    client = FakeCloudTrail(pages)
    src = CloudTrailSource(client, ACCOUNT, sleep=sleeps.append, clock=lambda: T0 + timedelta(minutes=20), **kwargs)
    return src, client, sleeps


CTX = RunContext(run_id=uuid.uuid4(), lab_id=uuid.uuid4(), scenario_id="iam_policy_modification",
                 started_at=T0 - timedelta(minutes=1))


# --- minimization -------------------------------------------------------------------
FORBIDDEN = (ACCOUNT, "arn:", SOURCE_IP, ACCESS_KEY, "Mozilla", "Boto3", SESSION, "AROA", "policyDocument",
             "Statement", "not authorized")


def test_minimized_record_keeps_only_safe_fields():
    kept = minimize(ct_event(), ACCOUNT)
    assert set(kept) == {"event_id", "event_time", "event_name", "event_source", "aws_region", "read_only",
                         "principal_type", "principal", "target_kind", "target_name", "policy_name", "error_code"}
    assert (kept["principal_type"], kept["principal"]) == ("AssumedRole", "cal-d4-scenario")
    assert (kept["target_kind"], kept["target_name"], kept["policy_name"]) == ("role", "cal-d4-lab", "cal-d4-marker")
    text = json.dumps(kept)
    for value in FORBIDDEN:
        assert value not in text, value


def test_denied_event_keeps_the_code_but_not_the_message():
    kept = minimize(ct_event(error="AccessDenied"), ACCOUNT)
    assert kept["error_code"] == "AccessDenied"
    assert all(value not in json.dumps(kept) for value in FORBIDDEN)


@pytest.mark.parametrize("identity, expected", [
    ({"type": "IAMUser", "userName": "bob", "arn": f"arn:aws:iam::{ACCOUNT}:user/bob", "accessKeyId": ACCESS_KEY},
     ("IAMUser", "bob")),
    ({"type": "Root", "arn": f"arn:aws:iam::{ACCOUNT}:root", "accountId": ACCOUNT}, ("Root", "root")),
    ({"type": "AWSService", "invokedBy": "cloudformation.amazonaws.com"},
     ("AWSService", "cloudformation.amazonaws.com")),
])
def test_principal_short_names(identity, expected):
    kept = minimize(ct_event(identity=identity), ACCOUNT)
    assert (kept["principal_type"], kept["principal"]) == expected
    assert ACCOUNT not in json.dumps(kept)


@pytest.mark.parametrize("detail", [
    ct_event(account=OTHER_ACCOUNT),
    ct_event(read_only=True),
    ct_event(source="s3.amazonaws.com"),
    ct_event(params={"roleName": "OrganizationAccountAccessRole", "policyName": "x"}),
    ct_event("DeleteRolePolicy", params={"roleName": "cal-d4-lab", "policyName": "cal-d4-marker"}),
    ct_event("DetachRolePolicy", params={"roleName": "cal-d4-lab", "policyArn": "arn:aws:iam::aws:policy/AWSDenyAll"}),
    ct_event("GetRole", params={"roleName": "cal-d4-lab"}),
    ct_event("PutUserPolicy", params={"userName": "cal-d4-lab", "policyName": "x"}),
    ct_event("AttachGroupPolicy", params={"groupName": "admins", "policyArn": "arn:aws:iam::aws:policy/x"}),
    ct_event("CreatePolicyVersion", params={"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/ProdPolicy"}),
    ct_event("CreatePolicyVersion", params={"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/cal-d4-baseline"}),
])
def test_anything_but_the_labs_policy_changes_is_dropped(detail):
    assert minimize(detail, ACCOUNT) is None


@pytest.mark.parametrize("detail, target", [
    (ct_event("AttachRolePolicy", params={"roleName": "cal-d4-lab", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
     ("role", "cal-d4-lab", "AdministratorAccess")),
    (ct_event("UpdateAssumeRolePolicy", params={"roleName": "cal-d4-lab", "policyDocument": "{}"}),
     ("role", "cal-d4-lab", None)),
    (ct_event("CreatePolicyVersion", params={"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/cal-d4/cal-d4-baseline",
                                             "setAsDefault": True}),
     ("policy", "cal-d4-baseline", "cal-d4-baseline")),
    (ct_event("SetDefaultPolicyVersion", params={"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/cal-d4/cal-d4-lab-boundary",
                                                 "versionId": "v2"}),
     ("policy", "cal-d4-lab-boundary", "cal-d4-lab-boundary")),
])
def test_lab_policy_changes_are_kept(detail, target):
    kept = minimize(detail, ACCOUNT)
    assert (kept["target_kind"], kept["target_name"], kept["policy_name"]) == target
    assert ACCOUNT not in json.dumps(kept) and "arn:" not in json.dumps(kept)


# --- the source ---------------------------------------------------------------------
def test_collect_pages_oldest_first_and_paces_requests():
    late, early = ct_event(when=T0 + timedelta(minutes=2)), ct_event(when=T0)
    src, client, sleeps = source([[late, ct_event(account=OTHER_ACCOUNT)], [early]])
    lines = src.collect(since=T0 - timedelta(minutes=1))
    assert [json.loads(line)["event_id"] for line in lines] == [early["eventID"], late["eventID"]]
    assert len(client.calls) == 2 and sleeps == [0.5]
    first = client.calls[0]
    assert first["LookupAttributes"] == [{"AttributeKey": "EventSource", "AttributeValue": "iam.amazonaws.com"}]
    assert first["StartTime"] == T0 - timedelta(minutes=1) and first["MaxResults"] == 50
    assert client.calls[1]["NextToken"] == "1"
    assert src.name == "cloudtrail" and src.late_arriving is True


def test_collect_skips_unreadable_entries():
    src, client, _ = source([[]])
    client.pages = [[ct_event()]]
    original = client.lookup_events

    def broken(**kwargs):
        response = original(**kwargs)
        response["Events"].append({"EventId": "x", "CloudTrailEvent": "not json"})
        response["Events"].append({"EventId": "y", "CloudTrailEvent": "[1, 2]"})
        return response
    client.lookup_events = broken
    assert len(src.collect(since=T0)) == 1


def test_throttling_is_retried_with_backoff():
    src, client, sleeps = source([[ct_event()]])
    client.errors = [AwsError("ThrottlingException"), AwsError("ThrottlingException")]
    assert len(src.collect(since=T0)) == 1
    assert sleeps == [1.0, 2.0]


@pytest.mark.parametrize("errors, code", [
    ([AwsError("ThrottlingException")] * 4, "ThrottlingException"),
    ([AwsError("AccessDeniedException")], "AccessDeniedException"),
    ([RuntimeError("arn:aws:iam::123456789012:role/x")], "RuntimeError"),
])
def test_errors_name_the_code_but_never_the_aws_message(errors, code):
    src, client, _ = source([[ct_event()]])
    client.errors = list(errors)
    with pytest.raises(TelemetrySourceError) as info:
        src.collect(since=T0)
    assert code in str(info.value) and ACCOUNT not in str(info.value) and "arn:" not in str(info.value)


def test_too_many_events_are_refused_not_truncated():
    src, _, _ = source([[] for _ in range(25)])
    with pytest.raises(TelemetrySourceError, match="more than 1000"):
        src.collect(since=T0)


def test_check_makes_one_small_lookup():
    src, client, _ = source()
    src.check()
    assert len(client.calls) == 1 and client.calls[0]["MaxResults"] == 1


# --- the normalizer ------------------------------------------------------------------
def normalized(detail):
    return normalize_cloudtrail(minimize(detail, ACCOUNT), CTX)


def test_marker_write_becomes_an_iam_policy_changed_event():
    detail = ct_event(when=T0)
    event = normalized(detail)
    assert isinstance(event, NormalizedEvent)
    assert (event.source, event.event_type, event.severity) == ("cloud", "iam_policy_changed", "medium")
    assert (event.actor, event.username, event.action, event.outcome) == (
        "cal-d4-scenario", "cal-d4-scenario", "iam:PutRolePolicy", "success")
    assert event.resource == "iam-role:cal-d4-lab" and event.provider == "aws" and event.region == "us-east-1"
    assert event.source_ip is None and event.cloud_account is None
    assert event.raw_event_reference == f"cloudtrail:iam:{detail['eventID']}"
    assert event.schema_version == SCHEMA_VERSION == "1.3"
    assert event.message == "cal-d4-scenario put inline policy cal-d4-marker on role cal-d4-lab"
    assert (event.run_id, event.lab_id, event.scenario_id) == (CTX.run_id, CTX.lab_id, CTX.scenario_id)
    assert event.correlation_key == f"run:{CTX.run_id}|actor:cal-d4-scenario"
    assert ACCOUNT not in event.model_dump_json() and "arn:" not in event.model_dump_json()


@pytest.mark.parametrize("error, outcome, severity", [
    ("AccessDenied", "denied", "low"), ("Client.UnauthorizedOperation", "denied", "low"),
    ("NoSuchEntity", "failure", "low"), ("MalformedPolicyDocument", "failure", "low"),
])
def test_failed_attempts_are_recorded_with_their_outcome(error, outcome, severity):
    event = normalized(ct_event(error=error))
    assert (event.outcome, event.severity) == (outcome, severity)
    assert event.message.endswith(f"({outcome}: {error})")


@pytest.mark.parametrize("role", ["cal-d4-responder", "cal-d4-monitor"])
def test_the_platforms_own_changes_are_bookkeeping(role):
    detail = ct_event("AttachRolePolicy", role=role,
                      params={"roleName": "cal-d4-lab", "policyArn": "arn:aws:iam::aws:policy/AWSDenyAll"})
    assert minimize(detail, ACCOUNT) is not None
    assert normalized(detail) is None


@pytest.mark.parametrize("name", ["cal-d4-responder", "cal-d4-monitor"])
@pytest.mark.parametrize("change", ["AttachRolePolicy", "PutRolePolicy"])
def test_an_iam_user_named_like_a_platform_role_is_never_ignored(name, change):
    """IAM users and roles have separate names: an IAM *user* called cal-d4-responder changing
    the lab role is not the platform and must raise an event (audit L1)."""
    params = ({"roleName": "cal-d4-lab", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
              if change == "AttachRolePolicy" else None)
    user = {"type": "IAMUser", "principalId": "AIDAEXAMPLEUSER", "userName": name, "accountId": ACCOUNT,
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "accessKeyId": ACCESS_KEY}
    detail = ct_event(change, params=params, identity=user)
    record = minimize(detail, ACCOUNT)
    assert (record["principal_type"], record["principal"]) == ("IAMUser", name)
    event = normalized(detail)
    assert event is not None and event.event_type == "iam_policy_changed"
    assert ACCOUNT not in event.model_dump_json() and "arn:" not in event.model_dump_json()


def test_only_an_assumed_role_session_of_a_platform_role_is_bookkeeping():
    record = minimize(ct_event("AttachRolePolicy", role="cal-d4-responder",
                               params={"roleName": "cal-d4-lab", "policyArn": "arn:aws:iam::aws:policy/AWSDenyAll"}),
                      ACCOUNT)
    assert record["principal_type"] == "AssumedRole"
    ctx = RunContext(run_id=uuid.uuid4(), lab_id=uuid.uuid4(), scenario_id="iam_policy_modification", started_at=T0)
    assert normalize_cloudtrail(record, ctx) is None
    for other in ("IAMUser", "Root", "Unknown", None):
        assert normalize_cloudtrail({**record, "principal_type": other}, ctx) is not None, other


@pytest.mark.parametrize("change", [
    {"event_id": ""}, {"event_time": "not a time"}, {"principal": ""}, {"event_name": "DeleteRolePolicy"},
    {"event_source": "s3.amazonaws.com"}, {"target_name": "OrganizationAccountAccessRole"},
    {"target_kind": "role", "event_name": "PutUserPolicy"},
])
def test_normalizer_never_invents_an_event(change):
    record = {**minimize(ct_event(), ACCOUNT), **change}
    assert normalize_cloudtrail(record, CTX) is None


def test_managed_policy_version_events_name_the_policy():
    event = normalized(ct_event("CreatePolicyVersion", params={
        "policyArn": f"arn:aws:iam::{ACCOUNT}:policy/cal-d4/cal-d4-baseline", "setAsDefault": True}))
    assert event.resource == "iam-policy:cal-d4-baseline" and event.action == "iam:CreatePolicyVersion"


# --- ingestion and the rule ----------------------------------------------------------------
@pytest.fixture
def run(db):
    lab = Lab(name="aws-iam-lab", target="aws_iam", environment="aws")
    db.add(lab)
    db.flush()
    row = ScenarioRun(lab_id=lab.id, scenario_id="iam_policy_modification", scenario_version="1.0.0",
                      status="running", parameters={}, started_at=T0 - timedelta(minutes=1))
    db.add(row)
    db.commit()
    return row


def ingest(db, run, pages):
    src, _, _ = source(pages)
    ctx = RunContext(run_id=run.id, lab_id=run.lab_id, scenario_id=run.scenario_id,
                     started_at=T0 - timedelta(minutes=1), until=T0 + timedelta(minutes=5))
    return TelemetryIngestor(db, src, ctx, normalizer=normalize_cloudtrail).ingest()


def test_ingestion_stores_minimized_raw_and_deduplicates(db, run):
    marker = ct_event(when=T0)
    responder = ct_event("AttachRolePolicy", role="cal-d4-responder", when=T0 + timedelta(minutes=1),
                         params={"roleName": "cal-d4-lab", "policyArn": "arn:aws:iam::aws:policy/AWSDenyAll"})
    outside = ct_event(when=T0 + timedelta(minutes=30))
    result = ingest(db, run, [[marker, responder, outside]])
    assert (result.stored, result.skipped, result.outside_window) == (1, 1, 1)
    (stored,) = db.query(Event).all()
    assert stored.raw == minimize(marker, ACCOUNT)
    assert all(value not in json.dumps(stored.raw) for value in FORBIDDEN)
    again = ingest(db, run, [[marker]])  # Event history returns it again on the next poll
    assert (again.stored, again.duplicates) == (0, 1)


def test_rule_fields_include_actor_action_and_outcome():
    rules = load_rules(ROOT / "rules")
    rule = rules["suspicious_iam_policy_change"]
    assert rule == load_rule(ROOT / "rules" / "suspicious_iam_policy_change.yaml")
    assert (rule.event_type, rule.group_fields, rule.match) == ("iam_policy_changed", ["actor", "resource"],
                                                               {"outcome": "success"})
    assert (rule.severity, rule.default_threshold, rule.default_window_seconds) == ("high", 1, 300)


def test_one_accepted_change_alerts_and_denied_attempts_do_not(db, run):
    rule = load_rule(ROOT / "rules" / "suspicious_iam_policy_change.yaml")
    check = RuleCheck(rule.id, rule.default_threshold, rule.default_window_seconds, "rule default")
    ingest(db, run, [[ct_event(error="AccessDenied", when=T0), ct_event(error="AccessDenied", when=T0)]])
    assert _evaluate(db, run, rule, check) == []
    ingest(db, run, [[ct_event(when=T0 + timedelta(seconds=30))]])
    (alert,) = _evaluate(db, run, rule, check)
    assert alert.rule_id == "suspicious_iam_policy_change" and alert.severity == "high"
    assert alert.title == "Suspicious IAM policy change (actor=cal-d4-scenario, resource=iam-role:cal-d4-lab)"
    assert ACCOUNT not in alert.title + alert.description


@pytest.mark.parametrize("region", ["eu-west-1", "us-west-2", None])
def test_lookup_outside_us_east_1_is_refused_before_any_call(region):
    """IAM is global: its CloudTrail events are only in us-east-1's Event history. A client
    for the lab region would silently find nothing, so the source refuses it."""
    client = FakeCloudTrail(region=region)
    src = CloudTrailSource(client, ACCOUNT, sleep=lambda s: None, clock=lambda: T0 + timedelta(minutes=20))
    for call in (src.check, lambda: src.collect(since=T0)):
        with pytest.raises(TelemetrySourceError, match="looked up in us-east-1"):
            call()
    assert client.calls == []
