"""D4 phase 1: AWS IAM lab settings and experiment authorizations.

No AWS call is made anywhere here: the account and region "observed from AWS" are
plain arguments. The account ids are AWS's documentation examples, not real ones.
"""
import dataclasses
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.cloud_lab import constants as c
from app.cloud_lab.authorization import CloudLabService, effective_status, fingerprint_of, scope_fingerprint
from app.config import AwsLabSettings, aws_lab_settings, get_settings
from app.errors import ApiError
from app.models import AuditLog, CloudExperimentAuthorization, Lab

from conftest import as_user

ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"
REGION = "us-east-1"
T0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
SCENARIO = "iam_policy_modification"


class Clock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, **kwargs):
        self.now += timedelta(**kwargs)


def settings_with(**aws):
    values = dict(enabled=True, live_operations=True, allowed_accounts=(ACCOUNT,), allowed_regions=(REGION,))
    values.update(aws)
    return dataclasses.replace(get_settings(), aws_lab=AwsLabSettings(**values))


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def make_service(db, clock):
    def make(actor="admin-alice", **aws):
        return CloudLabService(db, settings_with(**aws), actor=actor, clock=clock)
    return make


GRANT = dict(account_id=ACCOUNT, region=REGION, role_path=c.ROLE_PATH, role_name=c.ROLE_NAME,
             scenario_ids=[SCENARIO], duration_minutes=60, max_runs=2, max_attempts=1,
             acknowledgement=True, granted_by="admin-alice")


def grant(service, **overrides):
    return service.grant(**{**GRANT, **overrides})


def use(service, row, **overrides):
    values = dict(confirm_fingerprint=row.scope_fingerprint, scenario_id=SCENARIO, attempts=1,
                  started_by="operator-bob", observed_account=ACCOUNT, observed_region=REGION)
    values.update(overrides)
    return service.authorize_run(row.id, **values)


def code_of(call):
    with pytest.raises(ApiError) as info:
        call()
    return info.value.error


# --- settings ---------------------------------------------------------------------
def test_aws_lab_is_off_by_default(monkeypatch):
    for name in ("AWS_LAB_ENABLED", "AWS_LIVE_OPERATIONS", "AWS_ALLOWED_ACCOUNTS", "AWS_ALLOWED_REGIONS"):
        monkeypatch.delenv(name, raising=False)
    aws = aws_lab_settings()
    assert aws == AwsLabSettings()
    assert not aws.enabled and not aws.live_operations and aws.allowed_accounts == () and aws.allowed_regions == ()


def _role_arns(monkeypatch, account=None):
    monkeypatch.setenv("AWS_LAB_PROFILE", "cal-d4")
    for role in ("monitor", "scenario", "responder"):
        monkeypatch.setenv(f"AWS_LAB_{role.upper()}_ROLE_ARN",
                           f"arn:aws:iam::{account or ACCOUNT}:role/cal-d4/cal-d4-{role}")


def test_aws_lab_settings_are_read_and_checked(monkeypatch):
    monkeypatch.setenv("AWS_LAB_ENABLED", "true")
    monkeypatch.setenv("AWS_ALLOWED_ACCOUNTS", f"{ACCOUNT}, {OTHER_ACCOUNT}")
    monkeypatch.setenv("AWS_ALLOWED_REGIONS", "us-east-1")
    aws = aws_lab_settings()   # enabled without live operations: database only
    assert aws.enabled and not aws.live_operations
    assert aws.allowed_accounts == (ACCOUNT, OTHER_ACCOUNT) and aws.allowed_regions == ("us-east-1",)
    monkeypatch.setenv("AWS_ALLOWED_ACCOUNTS", ACCOUNT)
    monkeypatch.setenv("AWS_LIVE_OPERATIONS", "true")
    _role_arns(monkeypatch)
    aws = aws_lab_settings()
    assert aws.live_operations and aws.responder_role_arn.endswith("/cal-d4/cal-d4-responder")


@pytest.mark.parametrize("change, message", [
    ({"AWS_ALLOWED_ACCOUNTS": None}, "AWS_ALLOWED_ACCOUNTS"),
    ({"AWS_ALLOWED_ACCOUNTS": "{ACCOUNT},{OTHER_ACCOUNT}"}, "exactly one account"),
    ({"AWS_ALLOWED_REGIONS": None}, "AWS_ALLOWED_REGIONS"),
    ({"AWS_LAB_RESPONDER_ROLE_ARN": None}, "AWS_LAB_RESPONDER_ROLE_ARN"),
    ({"AWS_LAB_PROFILE": None}, "AWS_LAB_PROFILE"),
    ({"AWS_LAB_PROFILE": ""}, "AWS_LAB_PROFILE"),
    ({"AWS_LAB_MONITOR_ROLE_ARN": "arn:aws:iam::{ACCOUNT}:role/cal-d4/cal-d4-scenario"}, "cal-d4-monitor"),
])
def test_live_operations_need_the_whole_scope(monkeypatch, change, message):
    monkeypatch.setenv("AWS_LAB_ENABLED", "true")
    monkeypatch.setenv("AWS_LIVE_OPERATIONS", "true")
    monkeypatch.setenv("AWS_ALLOWED_ACCOUNTS", ACCOUNT)
    monkeypatch.setenv("AWS_ALLOWED_REGIONS", "us-east-1")
    _role_arns(monkeypatch)
    for name, value in change.items():
        if value is None:
            monkeypatch.delenv(name)
        else:
            monkeypatch.setenv(name, value.format(ACCOUNT=ACCOUNT, OTHER_ACCOUNT=OTHER_ACCOUNT))
    with pytest.raises(ValueError, match=message) as info:
        aws_lab_settings()
    assert ACCOUNT not in str(info.value)


@pytest.mark.parametrize("env, message", [
    ({"AWS_LIVE_OPERATIONS": "true"}, "needs AWS_LAB_ENABLED"),
    ({"AWS_LAB_ENABLED": "true", "AWS_ALLOWED_ACCOUNTS": "12345"}, "12-digit"),
    ({"AWS_LAB_ENABLED": "true", "AWS_ALLOWED_ACCOUNTS": "arn:aws:iam::123456789012:root"}, "12-digit"),
    ({"AWS_LAB_ENABLED": "true", "AWS_ALLOWED_REGIONS": "US-EAST-1"}, "region names"),
    ({"AWS_LAB_ENABLED": "maybe"}, "true or false"),
])
def test_malformed_aws_lab_settings_are_refused(monkeypatch, env, message):
    for name in ("AWS_LAB_ENABLED", "AWS_LIVE_OPERATIONS", "AWS_ALLOWED_ACCOUNTS", "AWS_ALLOWED_REGIONS"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=message):
        aws_lab_settings()


def test_malformed_account_message_does_not_echo_the_value(monkeypatch):
    monkeypatch.setenv("AWS_LAB_ENABLED", "true")
    monkeypatch.setenv("AWS_ALLOWED_ACCOUNTS", "9876543210987")
    with pytest.raises(ValueError) as info:
        aws_lab_settings()
    assert "9876543210987" not in str(info.value)


# --- grant ------------------------------------------------------------------------
def test_grant_records_the_exact_scope(make_service, db):
    row = grant(make_service())
    assert row.status == "active" and effective_status(row, T0) == "active"
    assert (row.account_id, row.region, row.role_path, row.role_name) == (ACCOUNT, REGION, "/cal-d4/", "cal-d4-lab")
    assert row.scenario_ids == [SCENARIO] and (row.max_runs, row.runs_used, row.max_attempts) == (2, 0, 1)
    assert row.expires_at.replace(tzinfo=timezone.utc) == T0 + timedelta(minutes=60)
    assert row.scope_fingerprint == fingerprint_of(row) and len(row.scope_fingerprint) == 64
    assert "********9012" in row.acknowledgement and ACCOUNT not in row.acknowledgement
    lab = db.get(Lab, row.lab_id)
    assert (lab.name, lab.environment, lab.target) == (c.LAB_NAME, "aws", "aws_iam")
    actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.timestamp))]
    assert actions == ["cloud_lab.created", "cloud_authorization.granted"]


def test_audit_rows_never_hold_the_full_account_id(make_service, db):
    service = make_service()
    row = grant(service)
    use(make_service(actor="operator-bob"), row)
    db.commit()
    make_service().revoke(row.id, revoked_by="admin-alice", reason="done")
    for entry in db.scalars(select(AuditLog)):
        assert ACCOUNT not in repr(entry.detail)


@pytest.mark.parametrize("overrides, code", [
    ({"acknowledgement": False}, "acknowledgement_required"),
    ({"account_id": OTHER_ACCOUNT}, "account_not_allowed"),
    ({"account_id": "12345678901"}, "invalid_account"),
    ({"account_id": "12345678901a"}, "invalid_account"),
    ({"region": "eu-west-1"}, "region_not_allowed"),
    ({"role_name": "cal-d4-lab2"}, "role_not_allowed"),
    ({"role_name": "OrganizationAccountAccessRole"}, "role_not_allowed"),
    ({"role_path": "/"}, "role_not_allowed"),
    ({"scenario_ids": []}, "scenario_not_allowed"),
    ({"scenario_ids": [SCENARIO, "authentication_abuse"]}, "scenario_not_allowed"),
    ({"duration_minutes": 0}, "invalid_duration_minutes"),
    ({"duration_minutes": 61}, "invalid_duration_minutes"),
    ({"max_runs": 0}, "invalid_max_runs"),
    ({"max_runs": 4}, "invalid_max_runs"),
    ({"max_attempts": 0}, "invalid_max_attempts"),
    ({"max_attempts": 4}, "invalid_max_attempts"),
    ({"max_attempts": True}, "invalid_max_attempts"),
])
def test_grant_refuses_anything_outside_the_limits(make_service, db, overrides, code):
    assert code_of(lambda: grant(make_service(), **overrides)) == code
    assert db.scalars(select(CloudExperimentAuthorization)).first() is None


def test_grant_refused_while_the_lab_is_disabled(make_service):
    assert code_of(lambda: grant(make_service(enabled=False, live_operations=False))) == "aws_lab_disabled"


def test_grant_does_not_need_live_operations(make_service):
    assert grant(make_service(live_operations=False)).status == "active"


def test_empty_allow_lists_refuse_every_grant(make_service):
    assert code_of(lambda: grant(make_service(allowed_accounts=()))) == "account_not_allowed"
    assert code_of(lambda: grant(make_service(allowed_regions=()))) == "region_not_allowed"


def test_a_foreign_lab_with_the_same_name_is_not_used(make_service, db):
    db.add(Lab(name=c.LAB_NAME, target="shopcloud", environment="docker"))
    db.commit()
    assert code_of(lambda: grant(make_service())) == "lab_name_taken"


# --- one active authorization per lab ---------------------------------------------
def test_only_one_active_authorization(make_service):
    service = make_service()
    first = grant(service)
    assert code_of(lambda: grant(service)) == "authorization_active"
    assert service.active().id == first.id


def test_a_used_up_authorization_is_retired_before_a_new_grant(make_service, clock, db):
    service = make_service()
    first = grant(service, duration_minutes=30)
    clock.advance(minutes=31)
    assert effective_status(first, clock()) == "expired" and service.active() is None
    second = grant(service)
    db.refresh(first)
    assert first.status == "expired" and second.status == "active"
    assert "cloud_authorization.expired" in [a.action for a in db.scalars(select(AuditLog))]


def test_spent_runs_retire_an_authorization(make_service, db):
    service = make_service()
    first = grant(service, max_runs=1)
    use(make_service(actor="operator-bob"), first)
    db.commit()
    assert effective_status(first) == "expired"
    assert grant(service).status == "active"


def test_database_allows_one_active_row_per_lab(make_service, db, clock):
    row = grant(make_service())
    db.add(CloudExperimentAuthorization(**{
        k: getattr(row, k) for k in (
            "lab_id", "account_id", "region", "role_path", "role_name", "scenario_ids", "max_runs",
            "max_attempts", "scope_fingerprint", "acknowledgement", "granted_by", "expires_at")
    }, status="active", runs_used=0))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()
    db.add(CloudExperimentAuthorization(**{
        k: getattr(row, k) for k in (
            "lab_id", "account_id", "region", "role_path", "role_name", "scenario_ids", "max_runs",
            "max_attempts", "scope_fingerprint", "acknowledgement", "granted_by", "expires_at")
    }, status="revoked", runs_used=0))
    db.commit()  # a revoked or expired row is not limited


# --- fingerprint ------------------------------------------------------------------
def test_fingerprint_covers_every_part_of_the_scope():
    base = dict(authorization_id=uuid.UUID(int=1), lab_id=uuid.UUID(int=2), account_id=ACCOUNT, region=REGION,
                role_path=c.ROLE_PATH, role_name=c.ROLE_NAME, scenario_ids=[SCENARIO], max_runs=1,
                max_attempts=1, expires_at=T0)
    reference = scope_fingerprint(**base)
    assert scope_fingerprint(**{**base, "expires_at": T0.replace(tzinfo=None)}) == reference
    for key, value in [("authorization_id", uuid.UUID(int=3)), ("lab_id", uuid.UUID(int=3)),
                       ("account_id", OTHER_ACCOUNT), ("region", "us-west-2"), ("role_path", "/"),
                       ("role_name", "x"), ("scenario_ids", ["other"]), ("max_runs", 2), ("max_attempts", 2),
                       ("expires_at", T0 + timedelta(seconds=1))]:
        assert scope_fingerprint(**{**base, key: value}) != reference, key


# --- authorize_run ------------------------------------------------------------------
def test_authorize_run_spends_one_run_and_audits(make_service, db):
    row = grant(make_service())
    run_id = uuid.uuid4()
    used = use(make_service(actor="operator-bob"), row, run_id=run_id)
    db.commit()
    assert used.runs_used == 1
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "cloud_authorization.used")).one()
    assert entry.actor == "operator-bob" and entry.detail["run_id"] == str(run_id)
    assert entry.detail["runs_used"] == 1 and entry.detail["started_by"] == "operator-bob"


def test_authorize_run_does_not_commit(make_service, db):
    row = grant(make_service())
    use(make_service(actor="operator-bob"), row)
    db.rollback()  # the run row failed to save: nothing is spent
    db.refresh(row)
    assert row.runs_used == 0
    assert db.scalars(select(AuditLog).where(AuditLog.action == "cloud_authorization.used")).first() is None


@pytest.mark.parametrize("overrides, code", [
    ({"started_by": "admin-alice"}, "separation_of_duties"),
    ({"confirm_fingerprint": "0" * 64}, "scope_not_confirmed"),
    ({"confirm_fingerprint": ""}, "scope_not_confirmed"),
    ({"confirm_fingerprint": None}, "scope_not_confirmed"),
    ({"scenario_id": "authentication_abuse"}, "scenario_not_authorized"),
    ({"attempts": 2}, "attempts_not_authorized"),
    ({"attempts": 0}, "attempts_not_authorized"),
    ({"observed_account": OTHER_ACCOUNT}, "account_mismatch"),
    ({"observed_region": "us-west-2"}, "region_mismatch"),
])
def test_authorize_run_refusals(make_service, db, overrides, code):
    row = grant(make_service())
    assert code_of(lambda: use(make_service(actor="operator-bob"), row, **overrides)) == code
    db.refresh(row)
    assert row.runs_used == 0


def test_allow_list_is_checked_again_at_run_time(make_service):
    row = grant(make_service())
    later = make_service(actor="operator-bob", allowed_accounts=(OTHER_ACCOUNT,))
    assert code_of(lambda: use(later, row)) == "account_mismatch"
    later = make_service(actor="operator-bob", allowed_regions=("us-west-2",))
    assert code_of(lambda: use(later, row)) == "region_mismatch"


def test_live_operations_switch_is_required_to_run(make_service):
    row = grant(make_service(live_operations=False))
    assert code_of(lambda: use(make_service(actor="operator-bob", live_operations=False), row)) \
        == "live_operations_disabled"
    assert code_of(lambda: use(make_service(actor="operator-bob", enabled=False, live_operations=False), row)) \
        == "aws_lab_disabled"


def test_a_run_needs_twenty_minutes_left(make_service, clock):
    row = grant(make_service(), duration_minutes=60)
    clock.advance(minutes=40)
    assert use(make_service(actor="operator-bob"), row).runs_used == 1  # exactly 20 left
    clock.advance(seconds=1)
    assert code_of(lambda: use(make_service(actor="operator-bob"), row)) == "authorization_ending"


def test_expired_revoked_and_spent_authorizations_refuse_runs(make_service, clock, db):
    operator = make_service(actor="operator-bob")
    row = grant(make_service(), max_runs=1)
    use(operator, row)
    db.commit()
    assert code_of(lambda: use(operator, row)) == "not_authorized"

    clock.advance(minutes=1)
    row = grant(make_service())
    make_service().revoke(row.id, revoked_by="admin-alice")
    assert code_of(lambda: use(operator, row)) == "not_authorized"

    row = grant(make_service())
    clock.advance(minutes=61)
    assert code_of(lambda: use(operator, row)) == "not_authorized"


def test_unknown_authorization(make_service):
    grant(make_service())
    assert code_of(lambda: make_service(actor="operator-bob").authorize_run(
        uuid.uuid4(), confirm_fingerprint="x", scenario_id=SCENARIO, attempts=1, started_by="operator-bob",
        observed_account=ACCOUNT, observed_region=REGION)) == "authorization_not_found"


# --- revoke and require_active --------------------------------------------------------
def test_revoke_records_who_and_why(make_service, db):
    row = grant(make_service())
    revoked = make_service(actor="operator-bob").revoke(row.id, revoked_by="operator-bob", reason="finished")
    assert (revoked.status, revoked.revoked_by, revoked.revoke_reason) == ("revoked", "operator-bob", "finished")
    assert revoked.revoked_at is not None
    assert code_of(lambda: make_service().revoke(row.id, revoked_by="admin-alice")) == "authorization_not_active"


def test_revoke_works_with_the_lab_disabled(make_service):
    row = grant(make_service())
    disabled = make_service(enabled=False, live_operations=False)
    assert disabled.revoke(row.id, revoked_by="admin-alice").status == "revoked"


def test_require_active(make_service, clock):
    service = make_service()
    assert code_of(service.require_active) == "not_authorized"
    row = grant(service)
    assert service.require_active().id == row.id
    clock.advance(minutes=61)
    assert code_of(service.require_active) == "not_authorized"


# --- API --------------------------------------------------------------------------
@pytest.fixture
def aws_client(app, client):
    app.dependency_overrides[get_settings] = lambda: settings_with()
    return client


def api_grant(client, lab_id, **overrides):
    body = {"account_id": ACCOUNT, "region": REGION, "role_path": c.ROLE_PATH, "role_name": c.ROLE_NAME,
            "scenario_ids": [SCENARIO], "duration_minutes": 60, "max_runs": 1, "max_attempts": 1,
            "acknowledgement": True}
    body.update(overrides)
    return client.post(f"/api/v1/cloud-labs/{lab_id}/authorizations", json=body)


def test_api_shows_the_lab_disabled_by_default(app, client):
    app.dependency_overrides[get_settings] = lambda: dataclasses.replace(get_settings(), aws_lab=AwsLabSettings())
    body = client.get("/api/v1/cloud-labs/aws-iam").json()
    assert body["enabled"] is False and body["live_operations"] is False and body["lab_id"] is None
    assert body["role"] == "/cal-d4/cal-d4-lab" and body["limits"]["max_runs"] == 3
    response = client.post("/api/v1/cloud-labs/aws-iam")
    assert response.status_code == 409 and response.json()["error"] == "aws_lab_disabled"


def test_api_grant_list_and_revoke(app, aws_client):
    lab_id = aws_client.post("/api/v1/cloud-labs/aws-iam").json()["lab_id"]
    created = api_grant(aws_client, lab_id)
    assert created.status_code == 201, created.text
    row = created.json()
    assert row["account"] == "********9012" and row["role"] == "/cal-d4/cal-d4-lab"
    assert row["status"] == "active" and row["granted_by"] == "test-admin" and len(row["scope_fingerprint"]) == 64
    assert ACCOUNT not in created.text

    lab = aws_client.get("/api/v1/cloud-labs/aws-iam")
    assert lab.json()["active_authorization"]["id"] == row["id"] and ACCOUNT not in lab.text
    listed = aws_client.get(f"/api/v1/cloud-labs/{lab_id}/authorizations")
    assert [r["id"] for r in listed.json()] == [row["id"]] and ACCOUNT not in listed.text

    as_user(app, role="operator", username="operator-bob")
    revoked = aws_client.post(f"/api/v1/cloud-labs/{lab_id}/authorizations/{row['id']}/revoke",
                              json={"reason": "demo finished"})
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked" and revoked.json()["revoked_by"] == "operator-bob"


def test_api_roles(app, aws_client):
    lab_id = aws_client.post("/api/v1/cloud-labs/aws-iam").json()["lab_id"]
    as_user(app, role="approver", username="approver-carol")
    assert api_grant(aws_client, lab_id).status_code == 403
    assert aws_client.post("/api/v1/cloud-labs/aws-iam").status_code == 403
    as_user(app, role="admin")
    row = api_grant(aws_client, lab_id).json()
    as_user(app, role="viewer", username="viewer-dan")
    assert aws_client.get(f"/api/v1/cloud-labs/{lab_id}/authorizations").status_code == 200
    assert aws_client.post(f"/api/v1/cloud-labs/{lab_id}/authorizations/{row['id']}/revoke").status_code == 403


def test_api_rejects_unknown_fields_and_wrong_lab(aws_client):
    lab_id = aws_client.post("/api/v1/cloud-labs/aws-iam").json()["lab_id"]
    assert api_grant(aws_client, lab_id, granted_by="someone-else").status_code == 422
    assert api_grant(aws_client, lab_id, role_arn="arn:aws:iam::123456789012:role/x").status_code == 422
    assert api_grant(aws_client, uuid.uuid4()).status_code == 404
    response = api_grant(aws_client, lab_id, max_attempts=5)
    assert response.status_code == 422 and response.json()["error"] == "invalid_max_attempts"


def test_api_service_dependency_uses_the_caller(app, aws_client):
    as_user(app, role="admin", username="admin-alice")
    lab_id = aws_client.post("/api/v1/cloud-labs/aws-iam").json()["lab_id"]
    assert api_grant(aws_client, lab_id).json()["granted_by"] == "admin-alice"
