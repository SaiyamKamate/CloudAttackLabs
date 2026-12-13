"""D4 phase 3: the cloud scenario end to end, and every refusal and failure path.

AWS is a stateful fake: IAM (iam_eval.FakeIam) enforces the template policies for the
calling platform role; the lab role's probes are evaluated from its live policies; and
every IAM write becomes a CloudTrail event that LookupEvents returns later. No AWS call,
credential or profile is involved. Account ids are AWS's documentation examples.
"""
import dataclasses
from types import SimpleNamespace
import json
import shutil
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.cloud_lab import constants as c
from app.cloud_lab import experiment
from app.cloud_lab import policies as p
from app.cloud_lab.aws import AwsAccessError, CallerIdentity, LabRoleClients
from app.config import AwsLabSettings, get_settings
from app.db import get_session
from app.lab_manager.router import get_adapter, get_target_clients
from app.main import create_app
from app.models import Alert, AuditLog, Base, CloudExperimentAuthorization, Event, ScenarioRun
from app.scenario_engine import runner
from app.scenario_engine import service as service_module
from app.scenario_engine.engine import ScenarioEngine
from app.scenario_engine.router import get_aws_clients, get_aws_sleep, get_scenario_engine
from app.schemas.scenario import ScenarioError, load_scenario
from conftest import FakeAdapter, FakeTarget, as_user
from iam_eval import AwsError, FakeIam

ROOT = Path(__file__).resolve().parents[2]
SHIPPED = ROOT / "scenarios"
API = "/api/v1"
ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"
REGION = "us-east-1"
IAM_EVENTS_REGION = "us-east-1"   # CloudTrail records IAM (global) calls here, whatever the lab region
LAB_REGION_ELSEWHERE = "eu-west-1"
SCENARIO = "iam_policy_modification"
TARGETS = {"shopcloud", "test_container"}
TERMINAL = ("completed", "incomplete", "failed", "cleaned_up")
ROLE_POLICIES = {
    "monitor": [p.monitor_role_document(ACCOUNT)],
    "scenario": [p.scenario_role_document(ACCOUNT)],
    "responder": [p.responder_role_document(ACCOUNT)],
}
WRITES = {"put_role_policy", "delete_role_policy", "attach_role_policy", "detach_role_policy"}


# --- the fake AWS ---------------------------------------------------------------------
class Recording:
    """One platform role's IAM client: enforced by FakeIam, and recorded in CloudTrail."""

    def __init__(self, aws, role):
        self._aws, self._role = aws, role
        self._view = aws.state.as_caller(ROLE_POLICIES[role])

    def __getattr__(self, name):
        method = getattr(self._view, name)
        if name not in WRITES:
            return method

        def call(**kwargs):
            # Like AWS: every answer, and every error but a timeout, carries the request id
            # that CloudTrail records as requestID.
            rid = str(uuid.uuid4())
            if self._role == "scenario" and self._aws.scenario_denied:
                error = AwsError("AccessDenied", "denied by a test")
                error.response["ResponseMetadata"] = {"RequestId": rid}
                self._aws.record(name, self._role, kwargs, "AccessDenied", rid)
                raise error
            try:
                result = method(**kwargs)
            except AwsError as exc:
                code = exc.response["Error"]["Code"]
                if code != "RequestTimeout":
                    exc.response["ResponseMetadata"] = {"RequestId": rid}
                self._aws.record(name, self._role, kwargs, code, rid)
                raise
            self._aws.record(name, self._role, kwargs, None, rid)
            if name == "put_role_policy" and self._aws.on_marker:
                self._aws.on_marker()
            return {**(result or {}), "ResponseMetadata": {"RequestId": rid}}
        return call


class LabIam:
    def __init__(self, aws):
        self.aws = aws

    def get_role(self, RoleName):
        if not self.aws.state.lab_role_allowed("iam:GetRole", p.role_arn(ACCOUNT)):
            raise AwsError("AccessDenied")
        return {"Role": {"RoleName": RoleName}}

    def list_role_policies(self, RoleName):
        if self.aws.p2_forced_allow or (self.aws.p2_allow_unless_quarantined and not self.aws.quarantined()):
            return {"PolicyNames": []}
        if self.aws.p2_stuck or not self.aws.state.lab_role_allowed("iam:ListRolePolicies", p.role_arn(ACCOUNT)):
            raise AwsError("AccessDenied")
        return {"PolicyNames": sorted(self.aws.state.inline)}


class LabS3:
    def __init__(self, aws):
        self.aws = aws

    def list_buckets(self):
        if not self.aws.state.lab_role_allowed("s3:ListAllMyBuckets", "*"):
            raise AwsError("AccessDenied")
        return {"Buckets": []}


class FakeTrail:
    """LookupEvents for one region. IAM's events are only in us-east-1's Event history."""

    def __init__(self, aws, region):
        self.aws = aws
        self.meta = SimpleNamespace(region_name=region)

    def lookup_events(self, **kwargs):
        with self.aws.lock:
            self.aws.lookups += 1
            self.aws.lookup_regions.append(self.meta.region_name)
            if self.meta.region_name != IAM_EVENTS_REGION:
                return {"Events": []}
            if self.aws.lookups <= self.aws.trail_delay_polls or self.aws.trail_never:
                return {"Events": []}
            start = kwargs["StartTime"]
            events = [d for d in self.aws.trail
                      if datetime.fromisoformat(d["eventTime"].replace("Z", "+00:00")) >= start.replace(microsecond=0)]
        return {"Events": [{"EventId": d["eventID"], "CloudTrailEvent": json.dumps(d)} for d in events]}


class FakeAws:
    def __init__(self):
        self.state = FakeIam(ACCOUNT)
        self.identity_value = CallerIdentity(ACCOUNT, REGION, "cal-d4-monitor")
        self.lock = threading.Lock()
        self.trail: list[dict] = []
        self.lookups = 0
        self.trail_delay_polls = 0
        self.trail_never = False
        self.p2_stuck = False
        self.scenario_denied = False
        self.identity_error = None
        self.cloudtrail_region = IAM_EVENTS_REGION
        self.lookup_regions: list[str] = []
        self.on_marker = None           # called after the marker is written (e.g. to quarantine)
        self.p2_forced_allow = False    # P2 allowed whatever the policies say
        self.p2_allow_unless_quarantined = False  # P2 allowed unless AWSDenyAll is attached
        self.lab_role_error = None      # assuming the lab role for probes fails

    def record(self, name, role, kwargs, error, request_id=None):
        operation = "".join(part.capitalize() for part in name.split("_"))
        params = {k[0].lower() + k[1:]: v for k, v in kwargs.items() if k != "PolicyDocument"}
        detail = {
            "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "iam.amazonaws.com", "eventName": operation, "awsRegion": IAM_EVENTS_REGION, "readOnly": False,
            "recipientAccountId": ACCOUNT, "eventID": str(uuid.uuid4()), "requestParameters": params,
            "requestID": request_id or str(uuid.uuid4()),
            "sourceIPAddress": "203.0.113.10", "userAgent": "Boto3/1.44.22",
            "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/cal-d4-{role}/s",
                             "sessionContext": {"sessionIssuer": {"userName": f"cal-d4-{role}",
                                                                  "arn": p.role_arn(ACCOUNT, f"cal-d4-{role}")}}},
        }
        if error:
            detail["errorCode"] = error
        with self.lock:
            self.trail.append(detail)

    # AwsClients
    def identity(self):
        if self.identity_error:
            raise self.identity_error
        return self.identity_value

    def iam(self, role):
        return Recording(self, role)

    def cloudtrail(self):
        return FakeTrail(self, self.cloudtrail_region)

    def quarantine_now(self, who="someone-else"):
        """AWSDenyAll attached by someone other than the platform (recorded in CloudTrail)."""
        if not self.quarantined():
            self.state.attached.append((c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN))
        self.record("attach_role_policy", who, {"RoleName": c.ROLE_NAME, "PolicyArn": p.QUARANTINE_ARN}, None)

    def lift_now(self, who="someone-else"):
        """AWSDenyAll detached by someone other than the platform (recorded in CloudTrail)."""
        self.state.attached = [(n, a) for n, a in self.state.attached if a != p.QUARANTINE_ARN]
        self.record("detach_role_policy", who, {"RoleName": c.ROLE_NAME, "PolicyArn": p.QUARANTINE_ARN}, None)

    def quarantined(self):
        return (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN) in self.state.attached

    def baseline_attached(self):
        return ((c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT)) in self.state.attached
                and self.state.managed[p.baseline_arn(ACCOUNT)] == p.baseline_document(ACCOUNT))

    def lab_role(self):
        if self.lab_role_error:
            raise self.lab_role_error
        return LabRoleClients(iam=LabIam(self), s3=LabS3(self))

    # what the tests look at
    def probe_results(self):
        from app.cloud_lab.probes import run_probes
        return run_probes(self.lab_role())

    def trail_events(self):
        return list(self.trail)

    def mutations(self):
        return [(name, args) for name, args in self.state.writes]

    def at_baseline(self):
        return (self.state.attached == [(c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT))]
                and self.state.inline == {} and self.state.managed[p.baseline_arn(ACCOUNT)] == p.baseline_document(ACCOUNT))


# --- the platform -----------------------------------------------------------------------
def aws_settings(**overrides):
    values = dict(enabled=True, live_operations=True, allowed_accounts=(ACCOUNT,), allowed_regions=(REGION,),
                  cloudtrail_settle_interval_seconds=0.02, cloudtrail_settle_timeout_seconds=2.0,
                  ownership_settle_seconds=0)  # the fake CloudTrail is complete at once
    values.update(overrides)
    return AwsLabSettings(**values)


@pytest.fixture(autouse=True)
def _clear_active_labs():
    service_module._active_labs.clear()
    yield
    service_module._active_labs.clear()


@pytest.fixture
def file_engine(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'cloud.db'}", connect_args={"check_same_thread": False},
                           poolclass=NullPool)
    Base.metadata.create_all(engine)
    with engine.connect() as conn:
        conn.exec_driver_sql("PRAGMA journal_mode=WAL")
        conn.exec_driver_sql("PRAGMA busy_timeout=5000")
    yield engine
    engine.dispose()


@pytest.fixture
def aws():
    return FakeAws()


@pytest.fixture
def env(file_engine, aws):
    """An app with the AWS IAM lab on, the fake AWS, and an admin's authorization."""
    state = {"settings": dataclasses.replace(get_settings(), aws_lab=aws_settings(),
                                             telemetry_collect_interval_seconds=0.05)}
    app = create_app()

    def _session():
        with Session(file_engine, expire_on_commit=False) as session:
            yield session

    adapter = FakeAdapter()
    app.dependency_overrides[get_session] = _session
    app.dependency_overrides[get_settings] = lambda: state["settings"]
    app.dependency_overrides[get_adapter] = lambda: adapter
    app.dependency_overrides[get_target_clients] = lambda: {"shopcloud": FakeTarget(adapter)}
    app.dependency_overrides[get_scenario_engine] = lambda: ScenarioEngine(
        state.get("scenarios", SHIPPED), TARGETS, {"test_container"}, {"aws_iam"})
    app.dependency_overrides[get_aws_clients] = lambda: (lambda: state.get("aws_factory", lambda: aws)())
    app.dependency_overrides[get_aws_sleep] = lambda: (lambda seconds: None)
    with TestClient(app) as client:
        as_user(app, "admin", "admin-alice")
        lab = client.post(f"{API}/cloud-labs/aws-iam").json()
        state.update(app=app, client=client, lab_id=lab["lab_id"], engine=file_engine)
        yield state


def grant(env, **overrides):
    as_user(env["app"], "admin", "admin-alice")
    body = {"account_id": ACCOUNT, "region": REGION, "role_path": c.ROLE_PATH, "role_name": c.ROLE_NAME,
            "scenario_ids": [SCENARIO], "duration_minutes": 60, "max_runs": 2, "max_attempts": 1,
            "acknowledgement": True, **overrides}
    response = env["client"].post(f"{API}/cloud-labs/{env['lab_id']}/authorizations", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def start(env, authorization, *, user="operator-bob", role="operator", **overrides):
    as_user(env["app"], role, user)
    body = {"scenario_id": SCENARIO, "authorization_id": authorization["id"],
            "confirm_scope_fingerprint": authorization["scope_fingerprint"], **overrides}
    return env["client"].post(f"{API}/labs/{env['lab_id']}/runs", json=body)


def wait(env, run_id, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        body = env["client"].get(f"{API}/runs/{run_id}").json()
        if body["status"] in TERMINAL:
            return body
        time.sleep(0.05)
    raise AssertionError(f"run {run_id} did not finish: {body}")


def runs_used(env, authorization):
    with Session(env["engine"]) as session:
        return session.get(CloudExperimentAuthorization, uuid.UUID(authorization["id"])).runs_used


def audits(env, action):
    with Session(env["engine"]) as session:
        return [a for a in session.scalars(select(AuditLog).where(AuditLog.action == action))]


# --- the scenario file and the catalogue -------------------------------------------------------
def test_shipped_cloud_scenario_is_valid_and_fixed():
    scenario = load_scenario(SHIPPED / f"{SCENARIO}.yaml", TARGETS | {"aws_iam"})
    assert (scenario.type, scenario.target) == ("cloud", "aws_iam")
    # The response is fixed: the quarantine of the lab role, with nothing to configure.
    assert (scenario.response.action, scenario.response.parameters, scenario.response.requires_approval,
            scenario.response.verification.check) == ("quarantine_iam_role", {}, True, "lab_role_quarantined")
    assert {pr.check for pr in scenario.prerequisites} == {"aws_identity", "iam_lab_baseline"}
    assert scenario.execution.parameters == {"attempts": 1} and scenario.cleanup.steps == ["reset_iam_lab_role"]
    assert scenario.detection.rule == "suspicious_iam_policy_change"


def _variant(tmp_path, change):
    import yaml

    data = yaml.safe_load((SHIPPED / f"{SCENARIO}.yaml").read_text(encoding="utf-8"))
    change(data)
    path = tmp_path / f"{SCENARIO}.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


@pytest.mark.parametrize("change, message", [
    (lambda d: d["execution"]["parameters"].update(policy_name="x"), "only the parameter 'attempts'"),
    (lambda d: d["execution"]["parameters"].update(policy_document="{}"), "only the parameter 'attempts'"),
    (lambda d: d["execution"]["parameters"].update(role_name="Admin"), "only the parameter 'attempts'"),
    (lambda d: d["execution"]["parameters"].update(attempts=4), "attempts"),
    (lambda d: d["execution"]["parameters"].update(attempts=True), "attempts"),
    (lambda d: d["execution"].update(timeout_seconds=181), "timeout_seconds"),
    (lambda d: d.update(prerequisites=[{"check": "aws_identity"}]), "exactly aws_identity and iam_lab_baseline"),
    (lambda d: d["cleanup"].update(steps=["reset_target_state"]), "reset_iam_lab_role"),
    (lambda d: d.update(response={"action": "temporary_rate_limit", "verification": {
        "check": "x", "description": "x"}}), "response must be exactly quarantine_iam_role"),
    (lambda d: d["response"].update(parameters={"role_name": "Admin"}), "response must be exactly"),
    (lambda d: d["response"].update(parameters={"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
     "response must be exactly"),
    (lambda d: d["response"]["verification"].update(check="anything"), "response must be exactly"),
    (lambda d: d["response"].update(requires_approval=False), "must require approval"),
])
def test_cloud_scenario_file_cannot_widen_what_it_does(tmp_path, change, message):
    with pytest.raises(ScenarioError, match=message):
        load_scenario(_variant(tmp_path, change), TARGETS | {"aws_iam"})


def test_the_iam_quarantine_is_a_cloud_scenario_response_only(tmp_path):
    import yaml

    data = yaml.safe_load((SHIPPED / "authentication_abuse.yaml").read_text(encoding="utf-8"))
    data["response"] = {"action": "quarantine_iam_role", "verification": {"check": "x", "description": "x"}}
    path = tmp_path / "authentication_abuse.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ScenarioError, match="response of a cloud scenario only"):
        load_scenario(path, TARGETS | {"aws_iam"})


def test_cloud_checks_belong_to_cloud_scenarios_only():
    import yaml

    data = yaml.safe_load((SHIPPED / "authentication_abuse.yaml").read_text(encoding="utf-8"))
    data["prerequisites"].append({"check": "aws_identity"})
    from app.schemas.scenario import ScenarioDefinition
    with pytest.raises(Exception, match="cloud scenario only"):
        ScenarioDefinition.model_validate(data)


def test_cloud_scenario_offered_only_with_the_lab_enabled(tmp_path):
    off = ScenarioEngine(SHIPPED, TARGETS, {"test_container"})
    on = ScenarioEngine(SHIPPED, TARGETS, {"test_container"}, {"aws_iam"})
    assert SCENARIO not in {s.id for s in off.list()}
    assert SCENARIO in {s.id for s in on.list()}
    assert {s.id for s in on.list()} - {s.id for s in off.list()} == {SCENARIO}
    folder = tmp_path / "s"
    folder.mkdir()
    shutil.copy(SHIPPED / "authentication_abuse.yaml", folder / "authentication_abuse.yaml")
    text = (folder / "authentication_abuse.yaml").read_text(encoding="utf-8").replace("target: shopcloud", "target: aws_iam")
    (folder / "authentication_abuse.yaml").write_text(text, encoding="utf-8")
    assert ScenarioEngine(folder, TARGETS, {"test_container"}, {"aws_iam"}).list() == []


def test_observation_still_checks_only_the_docker_rules():
    from app.detection.checks import observation_checks
    from app.detection.rules import load_rules

    on = ScenarioEngine(SHIPPED, TARGETS, {"test_container"}, {"aws_iam"})
    checks = observation_checks(load_rules(ROOT / "rules"), on.list())
    assert {ch.rule for ch in checks} == {"http_method_abuse", "repeated_failed_logins", "repeated_access_denied",
                                          "suspicious_container_process"}


# --- the handle ---------------------------------------------------------------------------
def test_handle_exposes_only_fixed_operations(aws):
    handle = experiment.IamScenarioHandle(aws, ACCOUNT, attempts=1, sleep=lambda s: None)
    public = {name for name in dir(handle) if not name.startswith("_")}
    assert public == {"write_marker", "probe", "wait_for_marker_effect", "close", "target"}
    assert not hasattr(handle, "__dict__")
    with pytest.raises(AttributeError):
        handle.clients = aws
    with pytest.raises(TypeError):
        handle.write_marker("cal-d4-baseline")  # no name, no document


def test_handle_attempt_budget_and_close(aws):
    handle = experiment.IamScenarioHandle(aws, ACCOUNT, attempts=1, sleep=lambda s: None)
    assert handle.probe() == {"P1": "allow", "P2": "deny", "P3": "deny"}
    assert handle.write_marker()["ok"]
    with pytest.raises(experiment.HandleClosed, match="no marker-write attempt"):
        handle.write_marker()
    assert handle.wait_for_marker_effect()["matched"]
    handle.close()
    for op in (handle.probe, handle.write_marker, handle.wait_for_marker_effect):
        with pytest.raises(experiment.HandleClosed):
            op()
    assert aws.mutations() == [("put_role_policy", {"PolicyName": c.MARKER_POLICY_NAME})]


def test_handle_writes_nothing_once_the_authorization_is_revoked(aws):
    handle = experiment.IamScenarioHandle(aws, ACCOUNT, attempts=1, sleep=lambda s: None,
                                          authorized=lambda: "the authorization was revoked")
    result = handle.write_marker()
    assert not result["ok"] and "revoked" in result["error"] and aws.mutations() == []


def test_cloud_script_timeout_closes_the_handle_and_waits_for_the_thread(tmp_path, aws):
    script = tmp_path / "slow.py"
    script.write_text(
        "import time\n"
        "def run(handle):\n"
        "    time.sleep(0.5)\n"
        "    try:\n"
        "        handle.write_marker()\n"
        "    except Exception as exc:\n"
        "        return {'exit_code': 1, 'error': type(exc).__name__}\n", encoding="utf-8")
    handle = experiment.IamScenarioHandle(aws, ACCOUNT, attempts=1, sleep=lambda s: None)
    before = threading.active_count()
    result = runner.execute_cloud_script(script, handle, timeout_seconds=0.1, stop_grace_seconds=5)
    assert result.outcome == "failed" and "timed out" in result.error and "still running" not in result.error
    assert aws.mutations() == []  # the late write was refused: the handle was already closed
    assert threading.active_count() <= before


def test_cloud_script_exception_and_bad_summary_fail_the_run(tmp_path, aws):
    for body, error in (("def run(handle):\n    raise RuntimeError('boom')\n", "script failed: RuntimeError: boom"),
                        ("def run(handle):\n    return 'nope'\n", "did not return a summary dict")):
        script = tmp_path / "bad.py"
        script.write_text(body, encoding="utf-8")
        result = runner.execute_cloud_script(script, experiment.IamScenarioHandle(aws, ACCOUNT, attempts=1),
                                             timeout_seconds=5)
        assert result.outcome == "failed" and error in result.error


# --- a whole run ----------------------------------------------------------------------------
def test_full_run_detects_the_marker_and_cleanup_restores_the_baseline(env, aws):
    authorization = grant(env)
    response = start(env, authorization)
    assert response.status_code == 201, response.text
    run = wait(env, response.json()["id"])
    assert run["status"] == "completed", run["error"]
    summary = run["summary"]
    assert summary["probes_before"] == {"P1": "allow", "P2": "deny", "P3": "deny"}
    assert summary["probes_after"]["probes"] == {"P1": "allow", "P2": "allow", "P3": "deny"}
    assert aws.mutations() == [("put_role_policy", {"PolicyName": c.MARKER_POLICY_NAME})]
    assert aws.state.inline == {c.MARKER_POLICY_NAME: p.marker_document(ACCOUNT)}  # kept for the response
    assert (c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT)) in aws.state.attached
    assert runs_used(env, authorization) == 1

    with Session(env["engine"]) as session:
        (event,) = session.scalars(select(Event).where(Event.run_id == uuid.UUID(run["id"]))).all()
        assert (event.source, event.event_type, event.actor, event.outcome) == (
            "cloud", "iam_policy_changed", "cal-d4-scenario", "success")
        assert event.source_ip is None and event.cloud_account is None
        (alert,) = session.scalars(select(Alert).where(Alert.run_id == uuid.UUID(run["id"]))).all()
        assert alert.rule_id == "suspicious_iam_policy_change" and alert.incident_id is not None
    (started,) = audits(env, "run.start")
    assert started.detail["account"] == "********9012" and started.detail["region"] == REGION
    assert started.detail["scope_fingerprint"] == authorization["scope_fingerprint"]
    for row in audits(env, "run.start") + audits(env, "run.finish") + audits(env, "cloud_authorization.used"):
        assert ACCOUNT not in json.dumps(row.detail) and "arn:" not in json.dumps(row.detail)

    cleaned = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert cleaned.status_code == 200, cleaned.text
    assert cleaned.json()["status"] == "cleaned_up"
    assert aws.at_baseline()
    assert aws.mutations()[-1] == ("delete_role_policy", {"PolicyName": c.MARKER_POLICY_NAME})
    (cleanup,) = audits(env, "cleanup")
    assert cleanup.detail["outcome"] == "success" and cleanup.detail["trigger"] == "manual"
    assert cleanup.detail["cloud"]["reset_iam_lab_role"]["probes"]["probes"] == probes_baseline()


def probes_baseline():
    return {"P1": "allow", "P2": "deny", "P3": "deny"}


def test_cloudtrail_arriving_late_is_waited_for(env, aws):
    aws.trail_delay_polls = 5  # the first five LookupEvents calls see nothing yet
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "completed", run["error"]
    assert aws.lookups > 5


def test_cloudtrail_never_arriving_fails_the_run_and_cleans_up(env, aws):
    aws.trail_never = True
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "failed" and "cloudtrail returned no CloudTrail IAM events" in run["error"]
    assert aws.at_baseline()  # the marker was removed by the automatic cleanup
    (cleanup,) = audits(env, "cleanup")
    assert cleanup.detail["trigger"] == "auto" and cleanup.detail["outcome"] == "success"


# --- refusals before anything changes ------------------------------------------------------
def refused(env, aws, authorization, status, code, **kwargs):
    response = start(env, authorization, **kwargs)
    assert response.status_code == status, response.text
    assert response.json()["error"] == code, response.json()
    assert aws.mutations() == [] and aws.at_baseline()
    assert runs_used(env, authorization) == 0
    with Session(env["engine"]) as session:
        assert session.scalars(select(ScenarioRun)).first() is None
    return response.json()


def test_the_granting_admin_cannot_start_the_run(env, aws):
    refused(env, aws, grant(env), 403, "separation_of_duties", user="admin-alice", role="admin")


@pytest.mark.parametrize("field, value, status, code", [
    ("confirm_scope_fingerprint", "0" * 64, 409, "scope_not_confirmed"),
    ("confirm_scope_fingerprint", "not-hex", 422, "validation_error"),
    ("confirm_scope_fingerprint", None, 422, "authorization_required"),
    ("authorization_id", None, 422, "authorization_required"),
    ("authorization_id", str(uuid.uuid4()), 404, "authorization_not_found"),
])
def test_authorization_and_fingerprint_are_required(env, aws, field, value, status, code):
    refused(env, aws, grant(env), status, code, **{field: value})


@pytest.mark.parametrize("identity, code", [
    (CallerIdentity(OTHER_ACCOUNT, REGION, "cal-d4-monitor"), "account_mismatch"),
    (CallerIdentity(ACCOUNT, "eu-west-1", "cal-d4-monitor"), "region_mismatch"),
    (CallerIdentity(ACCOUNT, REGION, "cal-d4-responder"), "aws_identity"),
    (CallerIdentity(ACCOUNT, REGION, ""), "aws_identity"),
])
def test_the_account_region_and_role_come_from_sts(env, aws, identity, code):
    authorization = grant(env)
    aws.identity_value = identity
    refused(env, aws, authorization, 409, code)


def test_aws_unavailable_refuses_the_run(env, aws):
    authorization = grant(env)
    aws.identity_error = AwsAccessError("STS GetCallerIdentity failed (ExpiredToken).", "ExpiredToken")
    body = refused(env, aws, authorization, 409, "aws_unavailable")
    assert "ExpiredToken" in body["detail"]
    env["aws_factory"] = lambda: (_ for _ in ()).throw(AwsAccessError("boto3 is not installed"))
    refused(env, aws, authorization, 409, "aws_unavailable")


@pytest.mark.parametrize("switches, code", [
    ({"enabled": True, "live_operations": False}, "live_operations_disabled"),
    ({"allowed_accounts": (OTHER_ACCOUNT,)}, "account_mismatch"),
    ({"allowed_regions": ("eu-west-1",)}, "region_mismatch"),
])
def test_switches_and_allow_lists_are_checked_again_at_start(env, aws, switches, code):
    authorization = grant(env)
    env["settings"] = dataclasses.replace(env["settings"], aws_lab=aws_settings(**switches))
    refused(env, aws, authorization, 409, code)


def test_expired_revoked_and_ending_authorizations_refuse(env, aws):
    authorization = grant(env, duration_minutes=19)  # under the 20 minutes a run needs
    refused(env, aws, authorization, 409, "authorization_ending")
    as_user(env["app"], "operator", "operator-bob")
    env["client"].post(f"{API}/cloud-labs/{env['lab_id']}/authorizations/{authorization['id']}/revoke")
    refused(env, aws, authorization, 409, "not_authorized")
    authorization = grant(env)
    with Session(env["engine"]) as session:
        row = session.get(CloudExperimentAuthorization, uuid.UUID(authorization["id"]))
        row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        session.commit()
    refused(env, aws, authorization, 409, "not_authorized")


def test_run_budget_is_enforced(env, aws):
    authorization = grant(env, max_runs=1)
    run = wait(env, start(env, authorization).json()["id"])
    assert env["client"].post(f"{API}/runs/{run['id']}/cleanup").status_code == 200
    response = start(env, authorization)
    assert response.status_code == 409 and response.json()["error"] == "not_authorized"
    assert runs_used(env, authorization) == 1


def test_attempts_above_the_authorization_are_refused(env, aws, tmp_path):
    folder = tmp_path / "scenarios"
    folder.mkdir()
    _variant(folder, lambda d: d["execution"]["parameters"].update(attempts=2)).rename(folder / f"{SCENARIO}.yaml")
    env["scenarios"] = folder
    shutil.copy(SHIPPED / "scripts" / "iam_policy_modification.py", folder / "x.py")  # scripts dir is unchanged
    refused(env, aws, grant(env, max_attempts=1), 409, "attempts_not_authorized")


@pytest.mark.parametrize("break_it, detail", [
    (lambda s: s.inline.update({c.MARKER_POLICY_NAME: p.marker_document(ACCOUNT)}), "no inline policy"),
    (lambda s: s.attached.append((c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN)), "only attached policy"),
    (lambda s: setattr(s, "attached", []), "cal-d4-baseline must be attached"),
    (lambda s: s.managed.update({p.baseline_arn(ACCOUNT): {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}}), "expected document"),
])
def test_failed_preflight_changes_nothing_and_spends_nothing(env, aws, break_it, detail):
    authorization = grant(env)
    break_it(aws.state)
    before = (dict(aws.state.inline), list(aws.state.attached))
    response = start(env, authorization)
    assert response.status_code == 409 and response.json()["error"] == "preflight_failed"
    assert detail in response.json()["detail"]
    assert aws.state.writes == [] and (aws.state.inline, aws.state.attached) == before
    assert runs_used(env, authorization) == 0
    (row,) = audits(env, "run.refused")
    assert row.detail["reason"] == "preflight_failed" and ACCOUNT not in json.dumps(row.detail)


def test_probes_off_the_baseline_fail_preflight(env, aws):
    authorization = grant(env)
    original = aws.lab_role
    aws.lab_role = lambda: LabRoleClients(iam=_AllowAll(), s3=LabS3(aws))
    response = start(env, authorization)
    aws.lab_role = original
    assert response.status_code == 409 and "probes are not at the baseline" in response.json()["detail"]
    assert aws.mutations() == [] and runs_used(env, authorization) == 0


class _AllowAll:
    def get_role(self, RoleName):
        return {}

    def list_role_policies(self, RoleName):
        return {}


@pytest.mark.parametrize("scenario_id", ["authentication_abuse", "benign_baseline"])
def test_the_aws_lab_runs_only_cloud_scenarios(env, aws, scenario_id):
    as_user(env["app"], "operator", "operator-bob")
    response = env["client"].post(f"{API}/labs/{env['lab_id']}/runs", json={"scenario_id": scenario_id})
    assert response.status_code == 409 and response.json()["error"] == "scenario_not_supported"


def test_a_shopcloud_lab_never_runs_the_cloud_scenario_or_takes_authorization_fields(env, aws):
    as_user(env["app"], "operator", "operator-bob")
    lab = env["client"].post(f"{API}/labs", json={"name": "shop", "target": "shopcloud"}).json()
    response = env["client"].post(f"{API}/labs/{lab['id']}/runs", json={"scenario_id": SCENARIO})
    assert response.status_code == 409 and response.json()["error"] == "scenario_not_supported"
    response = env["client"].post(f"{API}/labs/{lab['id']}/runs", json={
        "scenario_id": "authentication_abuse", "authorization_id": str(uuid.uuid4())})
    assert response.status_code == 422 and response.json()["error"] == "not_a_cloud_run"


@pytest.mark.parametrize("operation", ["start", "stop", "reset"])
def test_the_aws_lab_is_never_driven_through_docker(env, operation):
    as_user(env["app"], "operator", "operator-bob")
    response = env["client"].post(f"{API}/labs/{env['lab_id']}/{operation}")
    assert response.status_code == 409 and response.json()["error"] == "cloud_lab"


def test_request_body_cannot_name_a_policy(env, aws):
    authorization = grant(env)
    response = start(env, authorization, policy_name="cal-d4-baseline")
    assert response.status_code == 422
    response = start(env, authorization, parameters={"policy_document": "{}"})
    assert response.status_code == 422
    assert aws.mutations() == []


# --- failures after the run started: automatic cleanup ------------------------------------------
def test_marker_write_denied_fails_the_run_and_cleanup_keeps_the_baseline(env, aws):
    aws.scenario_denied = True
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "failed" and "AccessDenied" in run["error"]
    assert aws.at_baseline()
    (cleanup,) = audits(env, "cleanup")
    assert cleanup.detail["trigger"] == "auto" and cleanup.detail["outcome"] == "success"


def test_marker_effect_not_observed_fails_and_cleans_up(env, aws):
    aws.p2_stuck = True
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "failed" and "not observed" in run["error"]
    assert aws.at_baseline()
    assert ("delete_role_policy", {"PolicyName": c.MARKER_POLICY_NAME}) in aws.mutations()


def test_authorization_revoked_during_the_run_blocks_the_write(env, aws, monkeypatch):
    monkeypatch.setattr(service_module.ScenarioService, "_still_authorized",
                        lambda self, authorization_id: "the authorization was revoked")
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "failed" and "revoked" in run["error"]
    assert aws.mutations() == [] and aws.at_baseline()


def test_failed_automatic_cleanup_is_reported_on_the_run(env, aws):
    aws.p2_stuck = True
    aws.state.fail_delete = True
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "failed" and "automatic cleanup failed" in run["error"]
    assert "still present" in run["error"]
    (cleanup,) = audits(env, "cleanup")
    assert cleanup.detail["outcome"] == "partial"
    assert (c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT)) in aws.state.attached


def test_a_crash_after_the_write_still_cleans_up(env, aws, monkeypatch):
    def crash(*args, **kwargs):
        raise RuntimeError("boom")
    monkeypatch.setattr(service_module, "run_shortfalls", crash)
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "failed" and run["error"] == "the run crashed; see backend logs"
    assert aws.at_baseline()
    (cleanup,) = audits(env, "cleanup")
    assert cleanup.detail["trigger"] == "auto"


def test_telemetry_unavailable_fails_before_any_change(env, aws):
    def broken(**kwargs):
        raise AwsError("AccessDeniedException", f"arn:aws:iam::{ACCOUNT}:role/x")
    original = aws.cloudtrail
    aws.cloudtrail = lambda: type("T", (), {"lookup_events": staticmethod(broken),
                                            "meta": SimpleNamespace(region_name=IAM_EVENTS_REGION)})()
    run = wait(env, start(env, grant(env)).json()["id"])
    aws.cloudtrail = original
    assert run["status"] == "failed" and "AccessDeniedException" in run["error"] and ACCOUNT not in run["error"]
    assert aws.mutations() == []  # the script never ran
    assert audits(env, "cleanup") == []  # nothing to clean


# --- cleanup needs no authorization ---------------------------------------------------------
def test_cleanup_works_after_the_authorization_expired_or_was_revoked(env, aws):
    authorization = grant(env)
    run = wait(env, start(env, authorization).json()["id"])
    assert run["status"] == "completed"
    with Session(env["engine"]) as session:
        row = session.get(CloudExperimentAuthorization, uuid.UUID(authorization["id"]))
        row.status, row.expires_at = "revoked", datetime.now(timezone.utc) - timedelta(minutes=1)
        session.commit()
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 200, response.text
    assert aws.at_baseline()


def test_cleanup_refuses_another_account_and_without_live_operations(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    aws.identity_value = CallerIdentity(OTHER_ACCOUNT, REGION, "cal-d4-monitor")
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 409 and response.json()["error"] == "aws_identity"
    aws.identity_value = CallerIdentity(ACCOUNT, REGION, "cal-d4-monitor")
    env["settings"] = dataclasses.replace(env["settings"], aws_lab=aws_settings(live_operations=False))
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 409 and response.json()["error"] == "live_operations_disabled"
    assert c.MARKER_POLICY_NAME in aws.state.inline  # nothing was touched


def test_failed_manual_cleanup_keeps_the_run_status_and_says_why(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    aws.state.fail_delete = True
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 502 and "still present" in response.json()["detail"]
    assert env["client"].get(f"{API}/runs/{run['id']}").json()["status"] == "completed"
    assert (c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT)) in aws.state.attached


# --- the collector cannot outlive the run -----------------------------------------------------
def test_collector_stops_when_cancelled(env):
    from app.telemetry.ingest import IngestResult
    from app.telemetry.normalize import RunContext

    class Never:
        name = "cloudtrail"
        late_arriving = True

        def collect(self, since=None):
            return []

        def check(self):
            return None

    svc = service_module.ScenarioService.__new__(service_module.ScenarioService)
    svc.settings = env["settings"]
    svc._ingest_once = lambda feed, ctx: IngestResult()
    feed = service_module.Feed(Never(), what="x", settle=True, poll_during_run=False,
                               settle_interval_seconds=30, settle_timeout_seconds=900)
    stop, cancel, errors = threading.Event(), threading.Event(), []
    ctx = RunContext(run_id=uuid.uuid4(), lab_id=None, scenario_id=SCENARIO, started_at=datetime.now(timezone.utc))
    worker = threading.Thread(target=svc._collect_loop, args=([feed], ctx, stop, errors, cancel), daemon=True)
    stop.set()
    started = time.monotonic()
    worker.start()
    time.sleep(0.2)
    cancel.set()
    worker.join(timeout=5)
    assert not worker.is_alive() and time.monotonic() - started < 5
    assert errors == [("collector", "stopped before cloudtrail settled")]


# --- regions: the lab region is checked; CloudTrail is always read in us-east-1 ------------------
def _two_regions(env):
    env["settings"] = dataclasses.replace(env["settings"], aws_lab=aws_settings(
        allowed_regions=(REGION, LAB_REGION_ELSEWHERE)))


def test_a_lab_in_another_region_finds_its_iam_event_in_us_east_1(env, aws):
    _two_regions(env)
    authorization = grant(env, region=LAB_REGION_ELSEWHERE)
    aws.identity_value = CallerIdentity(ACCOUNT, LAB_REGION_ELSEWHERE, "cal-d4-monitor")
    run = wait(env, start(env, authorization).json()["id"])
    assert run["status"] == "completed", run["error"]
    assert aws.lookup_regions and set(aws.lookup_regions) == {IAM_EVENTS_REGION}
    with Session(env["engine"]) as session:
        (event,) = session.scalars(select(Event).where(Event.run_id == uuid.UUID(run["id"]))).all()
        assert event.region == IAM_EVENTS_REGION  # the event's own awsRegion, not the lab region
    (started,) = audits(env, "run.start")
    assert started.detail["region"] == LAB_REGION_ELSEWHERE
    assert started.detail["cloudtrail_lookup_region"] == IAM_EVENTS_REGION


def test_a_cloudtrail_client_for_the_lab_region_fails_before_any_change(env, aws):
    _two_regions(env)
    authorization = grant(env, region=LAB_REGION_ELSEWHERE)
    aws.identity_value = CallerIdentity(ACCOUNT, LAB_REGION_ELSEWHERE, "cal-d4-monitor")
    aws.cloudtrail_region = LAB_REGION_ELSEWHERE  # a wrongly built client would find nothing
    run = wait(env, start(env, authorization).json()["id"])
    assert run["status"] == "failed" and "looked up in us-east-1" in run["error"]
    assert aws.mutations() == [] and aws.lookup_regions == []


@pytest.mark.parametrize("authorized, session", [(LAB_REGION_ELSEWHERE, REGION), (REGION, LAB_REGION_ELSEWHERE)])
def test_the_session_region_must_be_the_authorized_region(env, aws, authorized, session):
    """Both regions are allow-listed; the session's configured region still has to be the
    one the authorization names."""
    _two_regions(env)
    authorization = grant(env, region=authorized)
    aws.identity_value = CallerIdentity(ACCOUNT, session, "cal-d4-monitor")
    refused(env, aws, authorization, 409, "region_mismatch")


# --- the cleanup state machine -----------------------------------------------------------------
def _cleanup_state(env, run_id):
    return env["client"].get(f"{API}/runs/{run_id}").json()["summary"]["cleanup"]


def _detaches(aws):
    return [args for name, args in aws.mutations() if name == "detach_role_policy"]


def test_failed_auto_cleanup_keeps_quarantine_and_manual_retry_recovers(env, aws):
    aws.on_marker = aws.quarantine_now   # someone else contains the role while the run is going
    aws.state.fail_delete = True         # the marker cannot be removed for now
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "failed"
    assert "automatic cleanup failed" in run["error"] and "stopped at 'marker_not_removed'" in run["error"]
    assert "the role stays quarantined" in run["error"] and "cal-d4-baseline is intact" in run["error"]
    assert f"POST /api/v1/runs/{run['id']}/cleanup" in run["error"]
    state = _cleanup_state(env, run["id"])
    assert (state["outcome"], state["stage"], state["quarantined"], state["baseline_ok"]) == (
        "partial", "marker_not_removed", True, True)
    assert aws.quarantined() and aws.baseline_attached() and _detaches(aws) == []
    (audit_row,) = audits(env, "cleanup")
    assert audit_row.detail["outcome"] == "partial"
    assert audit_row.detail["cloud"]["reset_iam_lab_role"]["stage"] == "marker_not_removed"

    # Still failing: a manual retry is refused the same way and changes nothing else.
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 502 and "marker_not_removed" in response.json()["detail"]
    assert aws.quarantined() and _detaches(aws) == []
    assert env["client"].get(f"{API}/runs/{run['id']}").json()["status"] == "failed"

    # The cause is fixed: the retry removes the marker and verifies the baseline. AWSDenyAll
    # was never the platform's (it wrote none), so it is left exactly as it is.
    aws.state.fail_delete = False
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 200 and response.json()["status"] == "cleaned_up"
    assert aws.quarantined() and _detaches(aws) == [] and c.MARKER_POLICY_NAME not in aws.state.inline
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["independent_quarantine"], state["requires_manual"]) == ("restored", True, False)
    assert state["ownership"]["verdict"] == "none"
    assert any("not by the platform" in step for step in state["recovery"])


def test_iam_read_lag_keeps_quarantine_until_absence_is_confirmed(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    _platform_quarantine(env, aws, run)
    aws.state.read_lag = 1000             # every read still shows the deleted marker
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 502 and "marker_not_removed" in response.json()["detail"]
    assert c.MARKER_POLICY_NAME not in aws.state.inline   # deleted, but not yet provably gone
    assert aws.quarantined() and _detaches(aws) == []
    aws.state._ghosts.clear()             # IAM caught up
    assert env["client"].post(f"{API}/runs/{run['id']}/cleanup").status_code == 200
    assert aws.at_baseline()


def test_a_failed_detach_is_partial_and_keeps_the_quarantine(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    _platform_quarantine(env, aws, run)
    aws.state.fail_detach = True
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 502 and "quarantine_detach_failed" in response.json()["detail"]
    state = _cleanup_state(env, run["id"])
    # The detach's outcome is unknown, so the path fails closed: AWSDenyAll re-attached and verified.
    assert (state["stage"], state["cause"], state["quarantined"], state["baseline_ok"]) == (
        "requarantined", "quarantine_detach_failed", True, True)
    assert state["requires_manual"] is False   # the role was verified clean before the detach
    assert c.MARKER_POLICY_NAME not in aws.state.inline and aws.quarantined()
    aws.state.fail_detach = False
    assert env["client"].post(f"{API}/runs/{run['id']}/cleanup").status_code == 200
    assert aws.at_baseline()


def test_a_wrong_baseline_keeps_quarantine_and_is_never_repaired(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    _platform_quarantine(env, aws, run)
    changed = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}
    aws.state.managed[p.baseline_arn(ACCOUNT)] = changed
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 502 and "baseline_mismatch" in response.json()["detail"]
    assert "cal-d4-baseline is NOT as expected" in response.json()["detail"]
    assert aws.quarantined() and _detaches(aws) == []
    assert aws.state.managed[p.baseline_arn(ACCOUNT)] == changed  # left for the user to repair


def test_probes_wrong_after_cleanup_are_reported_and_nothing_is_reattached(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    aws.p2_forced_allow = True
    response = env["client"].post(f"{API}/runs/{run['id']}/cleanup")
    assert response.status_code == 502 and "probes_mismatch" in response.json()["detail"]
    assert not any(name == "attach_role_policy" for name, _ in aws.mutations())
    assert aws.at_baseline()  # the policies are right; the probes say the effect is not (yet)
    aws.p2_forced_allow = False
    assert env["client"].post(f"{API}/runs/{run['id']}/cleanup").status_code == 200


def test_a_failed_run_is_not_shown_finished_until_its_cleanup_is_over(env, aws, monkeypatch):
    """While AWS is being reset the run stays active, so no manual cleanup can race it."""
    aws.p2_stuck = True
    entered, release = threading.Event(), threading.Event()
    real_reset = service_module.cloud_experiment.reset_lab_role

    def slow_reset(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return real_reset(*args, **kwargs)
    monkeypatch.setattr(service_module.cloud_experiment, "reset_lab_role", slow_reset)
    run_id = start(env, grant(env)).json()["id"]
    assert entered.wait(10)
    assert env["client"].get(f"{API}/runs/{run_id}").json()["status"] == "running"
    response = env["client"].post(f"{API}/runs/{run_id}/cleanup")
    assert response.status_code == 409 and response.json()["error"] == "run_in_progress"
    release.set()
    run = wait(env, run_id)
    assert run["status"] == "failed" and aws.at_baseline()


# --- fail-closed after AWSDenyAll was lifted ---------------------------------------------------
READ_ONLY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"


def _platform_quarantine(env, aws, run):
    """The response quarantines the role (requested, then approved separately): an AWSDenyAll
    whose every write the platform recorded, so CloudTrail can establish it is its own. The
    IAM write log is cleared afterwards, so a test sees only what the cleanup does."""
    (incident,) = env["client"].get(f"{API}/incidents", params={"run_id": run["id"]}).json()
    as_user(env["app"], "operator", "operator-carol")
    row = env["client"].post(f"{API}/incidents/{incident['id']}/responses")
    assert row.status_code == 201, row.text
    as_user(env["app"], "approver", "approver-dave")
    body = env["client"].post(f"{API}/responses/{row.json()['id']}/approve", json={"reason": "contain"}).json()
    assert body["status"] == "verified", body
    as_user(env["app"], "operator", "operator-bob")
    aws.state.writes.clear()
    return body


def _contained_run(env, aws):
    """A completed run whose role was then quarantined by the platform's response."""
    run = wait(env, start(env, grant(env)).json()["id"])
    assert run["status"] == "completed", run["error"]
    _platform_quarantine(env, aws, run)
    return run


def _cleanup(env, run):
    return env["client"].post(f"{API}/runs/{run['id']}/cleanup")


def _attaches(aws):
    return [args for name, args in aws.mutations() if name == "attach_role_policy"]


def _baseline_never_touched(aws, document=None):
    assert aws.state.managed[p.baseline_arn(ACCOUNT)] == (document or p.baseline_document(ACCOUNT))
    for name, args in aws.mutations():
        assert args in ({"PolicyName": c.MARKER_POLICY_NAME}, {"PolicyArn": p.QUARANTINE_ARN}), (name, args)


def test_detach_propagation_delay_is_waited_out_without_requarantine(env, aws):
    run = _contained_run(env, aws)
    aws.state.detach_lag = 3                      # reads still list AWSDenyAll for a while
    response = _cleanup(env, run)
    assert response.status_code == 200, response.text
    assert aws.at_baseline() and _attaches(aws) == []
    _baseline_never_touched(aws)


def test_aws_error_after_the_detach_requarantines_and_verifies(env, aws):
    run = _contained_run(env, aws)
    aws.state.on_detach = lambda: setattr(aws.state, "fail_list_attached", 3)  # Throttling on the next reads
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["cause"], state["quarantined"], state["requires_manual"]) == (
        "requarantined", "verification_failed", True, True)
    assert "role re-quarantined" in response.json()["detail"] and "Do not retry" in response.json()["detail"]
    assert aws.quarantined() and _attaches(aws) == [{"PolicyArn": p.QUARANTINE_ARN}]
    _baseline_never_touched(aws)


def test_persistent_read_errors_after_the_detach_report_uncertain(env, aws):
    run = _contained_run(env, aws)
    aws.state.on_detach = lambda: setattr(aws.state, "fail_list_attached", 10_000)
    response = _cleanup(env, run)
    assert response.status_code == 502 and "UNCERTAIN STATE" in response.json()["detail"]
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["requires_manual"]) == ("uncertain", True)
    assert state["quarantined"] is None          # never claimed without a successful read
    assert aws.quarantined()                     # the re-attach did happen; it just could not be proven
    _baseline_never_touched(aws)


def test_a_policy_attached_concurrently_after_the_detach_is_contained_not_removed(env, aws):
    run = _contained_run(env, aws)
    aws.state.managed[READ_ONLY_ARN] = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iam:List*", "Resource": "*"}]}
    aws.state.on_detach = lambda: aws.state.attached.append(("ReadOnlyAccess", READ_ONLY_ARN))
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["cause"], state["quarantined"]) == ("requarantined", "verification_failed", True)
    assert "ReadOnlyAccess" in state["error"]
    assert ("ReadOnlyAccess", READ_ONLY_ARN) in aws.state.attached   # left for a person: never removed
    assert aws.quarantined()
    _baseline_never_touched(aws)


def test_probes_wrong_after_the_detach_are_contained_by_requarantine(env, aws):
    run = _contained_run(env, aws)
    aws.p2_allow_unless_quarantined = True
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["cause"], state["quarantined"]) == ("requarantined", "probes_mismatch", True)
    assert aws.quarantined()
    _baseline_never_touched(aws)


def test_probes_still_allowed_under_the_requarantine_are_uncertain(env, aws):
    run = _contained_run(env, aws)
    aws.p2_forced_allow = True                   # even AWSDenyAll does not show as effective
    response = _cleanup(env, run)
    assert response.status_code == 502 and "UNCERTAIN STATE" in response.json()["detail"]
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["cause"], state["quarantined"]) == ("uncertain", "probes_mismatch", True)
    assert aws.quarantined()
    _baseline_never_touched(aws)


@pytest.mark.parametrize("mode, stage, attached", [
    ("error_before", "uncertain", False),        # the attach was refused and not applied
    ("error_after", "requarantined", True),      # it errored but was applied: verified anyway
])
def test_requarantine_errors_are_verified_not_trusted(env, aws, mode, stage, attached):
    run = _contained_run(env, aws)
    aws.p2_allow_unless_quarantined = True
    aws.state.attach_mode = mode
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["quarantined"]) == (stage, attached)
    assert aws.quarantined() is attached
    _baseline_never_touched(aws)


@pytest.mark.parametrize("lag, stage", [(3, "requarantined"), (10_000, "uncertain")])
def test_requarantine_propagation_delay(env, aws, lag, stage):
    run = _contained_run(env, aws)
    aws.p2_allow_unless_quarantined = True
    aws.state.attach_lag = lag                   # the monitor's reads do not list it yet
    response = _cleanup(env, run)
    assert response.status_code == 502
    assert _cleanup_state(env, run["id"])["stage"] == stage
    assert aws.quarantined()                     # attached either way; only proven in time or not
    _baseline_never_touched(aws)


def test_probes_that_cannot_run_after_the_detach_are_uncertain(env, aws):
    run = _contained_run(env, aws)
    aws.state.on_detach = lambda: setattr(aws, "lab_role_error", AwsAccessError(
        "Assuming a CloudAttackLab role failed (AccessDenied).", "AccessDenied"))
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["quarantined"]) == ("uncertain", True)   # contained, but unproven
    assert aws.quarantined()
    _baseline_never_touched(aws)


def _set_captured_pre_state(env, run, value):
    with Session(env["engine"]) as session:
        row = session.get(ScenarioRun, uuid.UUID(run["id"]))
        parameters = dict(row.parameters)
        if value is None:
            parameters.pop("quarantine_preexisting")
        else:
            parameters["quarantine_preexisting"] = value
        row.parameters = parameters
        session.commit()


def test_a_preexisting_quarantine_is_never_detached_or_reattached(env, aws):
    run = _contained_run(env, aws)
    _set_captured_pre_state(env, run, True)
    response = _cleanup(env, run)
    assert response.status_code == 200, response.text
    assert aws.quarantined() and _detaches(aws) == [] and _attaches(aws) == []
    aws.p2_forced_allow = True                   # and if its effect cannot be seen: report, never touch
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["cause"], state["requires_manual"]) == ("uncertain", "probes_mismatch", True)
    assert aws.quarantined() and _detaches(aws) == [] and _attaches(aws) == []
    _baseline_never_touched(aws)


def test_a_missing_preexisting_quarantine_is_reported_not_attached(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    _set_captured_pre_state(env, run, True)      # recorded as pre-existing, but it is gone
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["requires_manual"]) == ("verification_failed", True)
    assert not aws.quarantined() and _attaches(aws) == []


def test_without_a_captured_pre_state_the_quarantine_is_never_lifted(env, aws):
    run = _contained_run(env, aws)
    _set_captured_pre_state(env, run, None)
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["quarantined"], state["requires_manual"]) == ("pre_state_unknown", True, True)
    assert aws.quarantined() and _detaches(aws) == []
    assert c.MARKER_POLICY_NAME not in aws.state.inline   # the marker is still removed
    _baseline_never_touched(aws)


def test_no_lift_means_no_new_quarantine_even_when_probes_disagree(env, aws):
    run = wait(env, start(env, grant(env)).json()["id"])
    aws.p2_forced_allow = True
    response = _cleanup(env, run)
    assert response.status_code == 502
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["cause"], state["quarantined"]) == ("uncertain", "probes_mismatch", False)
    assert _attaches(aws) == []                  # a new quarantine is a response: a person decides


def test_automatic_cleanup_never_lifts_an_awsdenyall_the_platform_did_not_attach(env, aws):
    """A run has no response, so an AWSDenyAll found by its automatic cleanup is someone else's."""
    aws.on_marker = aws.quarantine_now
    aws.p2_stuck = True                          # the run fails, so the automatic cleanup runs
    authorization = grant(env)
    run = wait(env, start(env, authorization).json()["id"])
    assert run["status"] == "failed"
    state = _cleanup_state(env, run["id"])
    assert (state["stage"], state["independent_quarantine"], state["quarantined"]) == ("restored", True, True)
    assert aws.quarantined() and _detaches(aws) == [] and _attaches(aws) == []
    assert c.MARKER_POLICY_NAME not in aws.state.inline
    _baseline_never_touched(aws)
    # Until its owner lifts it, pre-flight refuses a new run; then it passes again.
    aws.on_marker, aws.p2_stuck = None, False
    refused = start(env, authorization)
    assert refused.status_code != 201 and aws.quarantined()
    aws.lift_now()
    second = start(env, authorization)
    assert second.status_code == 201, second.text
    assert wait(env, second.json()["id"])["status"] == "completed"


# --- an uncertain state blocks new runs until recovery is verified -------------------------------
def test_uncertain_no_lift_state_blocks_new_runs_until_recovery_is_verified(env, aws):
    authorization = grant(env, max_runs=3)
    first = wait(env, start(env, authorization).json()["id"])
    assert first["status"] == "completed"

    # Nothing was lifted, yet the probes see more than the policies allow.
    aws.p2_forced_allow = True
    response = _cleanup(env, first)
    assert response.status_code == 502 and "UNCERTAIN STATE" in response.json()["detail"]
    state = _cleanup_state(env, first["id"])
    assert (state["stage"], state["cause"], state["requires_manual"], state["quarantined"]) == (
        "uncertain", "probes_mismatch", True, False)
    assert state["probes"]["P2"] == "allow" and state["probe_tries"] >= 1   # the evidence is kept
    assert any("attach AWSDenyAll by hand" in step for step in state["recovery"])
    assert any(f"/runs/{first['id']}/cleanup" in step for step in state["recovery"])
    assert _attaches(aws) == []                                           # never quarantined on its own
    for text in (json.dumps(state), response.json()["detail"]):
        assert ACCOUNT not in text and "arn:" not in text

    # The probes look fine again, so pre-flight alone would pass: the block still holds.
    aws.p2_forced_allow = False
    writes_before, used_before = list(aws.state.writes), runs_used(env, authorization)
    response = start(env, authorization)
    assert response.status_code == 409 and response.json()["error"] == "recovery_required"
    assert first["id"] in response.json()["detail"]
    assert aws.state.writes == writes_before and runs_used(env, authorization) == used_before
    with Session(env["engine"]) as session:
        assert len(session.scalars(select(ScenarioRun)).all()) == 1

    # A failed verification keeps the block.
    aws.p2_forced_allow = True
    assert _cleanup(env, first).status_code == 502
    aws.p2_forced_allow = False
    assert start(env, authorization).json()["error"] == "recovery_required"

    # An operator verifies the recovery: cleanup reaches 'restored', and runs may start again.
    response = _cleanup(env, first)
    assert response.status_code == 200, response.text
    state = _cleanup_state(env, first["id"])
    assert (state["stage"], state["requires_manual"], state["verified_by"]) == ("restored", False, "operator-bob")
    assert "recovery" not in state
    second = start(env, authorization)
    assert second.status_code == 201, second.text
    assert wait(env, second.json()["id"])["status"] == "completed"


def test_a_requarantined_run_also_blocks_new_runs(env, aws):
    authorization = grant(env, max_runs=3)
    run = wait(env, start(env, authorization).json()["id"])
    _platform_quarantine(env, aws, run)
    aws.state.on_detach = lambda: setattr(aws.state, "fail_list_attached", 3)
    assert _cleanup(env, run).status_code == 502
    assert _cleanup_state(env, run["id"])["stage"] == "requarantined"
    response = start(env, authorization)
    assert response.status_code == 409 and response.json()["error"] == "recovery_required"
