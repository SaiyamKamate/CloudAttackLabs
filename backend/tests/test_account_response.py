"""Mini-project M1: the suspend_test_account response for unauthorized_resource_access.

The account comes from the incident's evidence (an authenticated 403), never from a
request or a parameter; execution needs approval; verification sends one deliberately
wrong login that must be refused as suspended; rollback re-enables the account and
verifies it; cleanup and lab reset revert it. The last tests run the backend's real
HTTP client against the real ShopCloud application (no Docker).
"""
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "shopcloud"))

from app.connectors.capabilities import evaluate, find  # noqa: E402
from app.connectors.registry import get_connector  # noqa: E402
from app.lab_manager.target import HttpTargetClient  # noqa: E402
from app.models import (  # noqa: E402
    Alert, AuditLog, Event, Incident, Lab, ResponseAction, ResponseResourceLock, ScenarioRun, Target,
)
from app.response.adapters import FAILED, PASSED, ActionContext, ShopCloudAccountAdapter  # noqa: E402
from app.response.catalog import get_spec  # noqa: E402
from app.response.errors import ResponseRefused  # noqa: E402
from app.response_manager.verification import WRONG_PASSWORD  # noqa: E402
from app.scenario_engine.engine import ScenarioEngine  # noqa: E402
from shop.main import create_app as create_shop  # noqa: E402

from conftest import TEST_USERNAME  # noqa: E402

API = "/api/v1"
SCENARIOS = ScenarioEngine(ROOT / "scenarios", {"shopcloud"})


def denial(run, username, i):
    """One authorization_denied event: a logged-in account refused the protected resource."""
    return Event(
        timestamp=datetime.now(timezone.utc), scenario_id="unauthorized_resource_access", source="application",
        event_type="authorization_denied", severity="low", source_ip="172.20.0.1", resource="shopcloud",
        message="Role is not allowed to read orders", raw_event_reference=f"docker:shopcloud:req-{uuid.uuid4()}",
        schema_version="1.1", lab_id=run.lab_id, run_id=run.id, username=username,
        raw={"event": "access_denied", "status": 403, "path": "/api/orders", "username": username},
    )


def make_incident(db, lab, run, usernames, *, event_type="authorization_denied"):
    incident = Incident(lab_id=lab.id, run_id=run.id, title="Unauthorized Resource Access")
    events = [denial(run, name, i) for i, name in enumerate(usernames)]
    for event in events:
        event.event_type = event_type
    alert = Alert(rule_id="repeated_access_denied", severity="medium", title="Repeated access denied",
                  description="8 denials", lab_id=lab.id, run_id=run.id, event_count=len(events),
                  incident=incident, events=events)
    db.add_all([incident, alert, *events])
    db.commit()
    return incident


@pytest.fixture
def d2(db, adapter):
    """A running lab with a finished unauthorized_resource_access run and its incident (lab_restricted)."""
    adapter.start()
    adapter.calls.clear()
    lab = Lab(name="d2-lab", target="shopcloud", status="running")
    db.add(lab)
    db.flush()
    run = ScenarioRun(lab_id=lab.id, scenario_id="unauthorized_resource_access", scenario_version="1.0.0",
                      status="completed")
    db.add(run)
    db.flush()
    incident = make_incident(db, lab, run, ["lab_restricted"] * 8)
    return {"lab": lab, "run": run, "lab_id": str(lab.id), "run_id": str(run.id), "incident_id": str(incident.id)}


def request(client, incident_id):
    return client.post(f"{API}/incidents/{incident_id}/responses")


def audit_actions(db, response_id):
    db.expire_all()
    rows = db.scalars(select(AuditLog).where(AuditLog.object_type == "response_action",
                                             AuditLog.object_id == response_id).order_by(AuditLog.id))
    return [row.action for row in rows]


# ======================================================================= catalog and scenario
def test_the_action_is_disruptive_reversible_and_takes_no_parameters():
    spec = get_spec("suspend_test_account")
    assert (spec.adapter, spec.disruptive, spec.reversible) == ("shopcloud_account", True, True)
    assert spec.verification.check == "login_refused_account_disabled"
    assert spec.validate_parameters({}) == {}
    with pytest.raises(ResponseRefused) as refused:
        spec.validate_parameters({"username": "lab_user"})  # never from parameters
    assert refused.value.error == "invalid_response_parameters"


def test_the_scenario_now_defines_the_suspension():
    scenario = SCENARIOS.get("unauthorized_resource_access")
    assert scenario.response.action == "suspend_test_account"
    assert scenario.response.parameters == {}


# ======================================================================= request, approve, verify
def test_request_takes_the_account_from_the_evidence_and_changes_nothing(client, d2, target, db):
    response = request(client, d2["incident_id"])
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["action"] == "suspend_test_account" and body["status"] == "pending_approval"
    assert body["parameters"] == {"username": "lab_restricted"}
    assert body["resource_key"] == f"shopcloud:{d2['lab_id']}:account:lab_restricted"
    assert "suspend 'lab_restricted'" in body["impact"]["change"]
    assert target.account_calls == [] and target.logins == []
    assert audit_actions(db, body["id"]) == ["response.requested"]


def test_approve_suspends_the_account_and_verifies_it_without_a_real_password(client, d2, target, db):
    body = request(client, d2["incident_id"]).json()
    approved = client.post(f"{API}/responses/{body['id']}/approve").json()

    assert approved["status"] == "verified", approved
    assert target.account_calls == [("lab_restricted", True)]
    assert target.disabled_accounts == {"lab_restricted"}
    # One verification login, deliberately wrong, refused as suspended.
    assert target.logins == [("lab_restricted", WRONG_PASSWORD)]
    result = approved["verification_result"]
    assert result["check"] == "login_refused_account_disabled" and result["passed"] is True
    assert result["received"]["login_status"] == 403
    assert result["received"]["account"]["disabled"] is True
    assert WRONG_PASSWORD not in str(result) and "lab-restricted-pass" not in str(result)
    assert audit_actions(db, body["id"]) == [
        "response.requested", "response.approved", "response.executed", "response.verified",
    ]
    approval = db.scalars(select(AuditLog).where(AuditLog.action == "response.approved")).one()
    assert approval.actor == TEST_USERNAME


def test_a_target_that_ignores_the_suspension_fails_verification(client, d2, target):
    target.ignores_suspension = True
    body = request(client, d2["incident_id"]).json()
    failed = client.post(f"{API}/responses/{body['id']}/approve").json()
    assert failed["status"] == "failed"
    assert failed["verification_result"]["passed"] is False
    assert failed["verification_result"]["received"]["login_status"] == 401


def test_a_target_that_refuses_the_change_fails_at_execution(client, d2, target):
    target.fail_accounts = True
    body = request(client, d2["incident_id"]).json()
    failed = client.post(f"{API}/responses/{body['id']}/approve").json()
    assert failed["status"] == "failed"
    assert target.disabled_accounts == set() and target.logins == []


def test_reject_changes_nothing(client, d2, target):
    body = request(client, d2["incident_id"]).json()
    rejected = client.post(f"{API}/responses/{body['id']}/reject", json={"reason": "not now"}).json()
    assert rejected["status"] == "rejected"
    assert target.account_calls == []


# ======================================================================= rollback and revert
def test_rollback_re_enables_the_account_and_verifies_it(client, d2, target, db):
    body = request(client, d2["incident_id"]).json()
    client.post(f"{API}/responses/{body['id']}/approve")
    assert target.disabled_accounts == {"lab_restricted"}

    done = client.post(f"{API}/responses/{body['id']}/rollback", json={"reason": "demo finished"}).json()
    assert done["status"] == "rolled_back", done
    assert target.account_calls[-1] == ("lab_restricted", False)
    assert target.disabled_accounts == set()
    assert done["rollback_result"]["verified"] is True
    probe = done["attempts"][-1]["result"]["probe"]
    assert probe["status"] == 401  # a wrong login is refused as wrong, no longer as suspended
    assert db.get(ResponseResourceLock, done["resource_key"]) is None


def test_cleanup_reset_reverts_the_suspension_with_a_baseline_check(client, d2, target, db):
    body = request(client, d2["incident_id"]).json()
    assert client.post(f"{API}/responses/{body['id']}/approve").json()["status"] == "verified"

    cleaned = client.post(f"{API}/runs/{d2['run_id']}/cleanup")
    assert cleaned.status_code == 200, cleaned.text
    assert target.reset_calls == 1 and target.disabled_accounts == set()
    assert client.get(f"{API}/responses/{body['id']}").json()["status"] == "reverted"
    reverted = db.scalars(select(AuditLog).where(AuditLog.action == "response.reverted")).one()
    assert reverted.detail["trigger"] == "cleanup:manual"
    assert reverted.detail["check"] == {"check": "account_enabled", "outcome": "passed",
                                        "found": {"username": "lab_restricted", "disabled": False,
                                                  "active_sessions": 0}}


def test_lab_reset_reverts_the_suspension(client, d2, target):
    body = request(client, d2["incident_id"]).json()
    client.post(f"{API}/responses/{body['id']}/approve")
    assert client.post(f"{API}/labs/{d2['lab_id']}/reset").status_code == 200
    assert client.get(f"{API}/responses/{body['id']}").json()["status"] == "reverted"
    assert target.disabled_accounts == set()


# ======================================================================= evidence rules
@pytest.mark.parametrize("usernames, error", [
    ([None] * 3, "no_account"),
    (["lab_restricted", "lab_user"], "several_accounts"),
    (["someone_real"] * 3, "not_a_test_account"),
])
def test_the_account_must_be_exactly_one_lab_test_account_from_the_evidence(client, d2, db, usernames, error):
    incident = make_incident(db, d2["lab"], d2["run"], usernames)
    refused = request(client, str(incident.id))
    assert refused.status_code == 409 and refused.json()["error"] == error
    assert db.scalars(select(ResponseAction).where(ResponseAction.incident_id == incident.id)).first() is None


def test_a_name_typed_into_a_failed_login_is_never_used(client, d2, db):
    # Only authenticated refusals count: failed logins carry whatever name the client typed.
    incident = make_incident(db, d2["lab"], d2["run"], ["lab_user"] * 5, event_type="authentication_failure")
    refused = request(client, str(incident.id))
    assert refused.status_code == 409 and refused.json()["error"] == "no_account"


# ======================================================================= the plan workflow (dashboard path)
def test_the_recommendation_becomes_a_plan_approved_by_a_second_person(client, app, d2, target, db):
    """M2 finding: a plan built from an evidence-bound recommendation was refused (the stored
    account was re-validated as if it were a parameter). The workflow now runs end to end."""
    from conftest import as_user

    as_user(app, role="approver", username="anna")
    recs = client.post(f"{API}/incidents/{d2['incident_id']}/recommendations").json()
    rec = next(r for r in recs if r["action"] == "suspend_test_account")
    assert rec["parameters"] == {"username": "lab_restricted"} and rec["blocked_reason"] is None
    created = client.post(f"{API}/incidents/{d2['incident_id']}/plans", json={"recommendation_ids": [rec["id"]]})
    assert created.status_code == 201, created.text
    plan = created.json()
    assert plan["actions"][0]["parameters"] == {"username": "lab_restricted"}
    submitted = client.post(f"{API}/plans/{plan['id']}/submit").json()
    assert submitted["status"] == "pending_approval" and target.account_calls == []

    own = client.post(f"{API}/plans/{plan['id']}/approve", json={"reason": "mine"})
    assert own.status_code == 403 and own.json()["error"] == "separation_of_duties"
    assert target.account_calls == []

    as_user(app, role="approver", username="bob")
    done = client.post(f"{API}/plans/{plan['id']}/approve", json={"reason": "go"}).json()
    assert done["status"] == "completed" and done["actions"][0]["status"] == "verified"
    assert target.account_calls == [("lab_restricted", True)]
    row = db.scalars(select(AuditLog).where(AuditLog.action == "response.approved")).one()
    assert row.actor == "bob"


def test_a_plan_is_refused_when_the_evidence_changed_after_the_recommendation(client, d2, db):
    rec = next(r for r in client.post(f"{API}/incidents/{d2['incident_id']}/recommendations").json()
               if r["action"] == "suspend_test_account")
    # The evidence now names another account: the recommendation no longer describes the incident.
    incident = db.get(Incident, uuid.UUID(d2["incident_id"]))
    for event in incident.alerts[0].events:
        event.username = "lab_user"
    db.commit()
    stale = client.post(f"{API}/incidents/{d2['incident_id']}/plans", json={"recommendation_ids": [rec["id"]]})
    assert stale.status_code == 409 and stale.json()["error"] == "recommendation_out_of_date"
    assert db.scalars(select(ResponseAction).where(ResponseAction.incident_id == incident.id)).first() is None


# ======================================================================= registered targets
def test_a_registered_shopcloud_needs_the_account_control_feature():
    connector = get_connector("shopcloud")
    assert connector.response_actions["suspend_test_account"] == "account_control"

    def check(features):
        target = Target(name="t", kind="shopcloud", base_url="http://127.0.0.1:8090", resolved_ip="127.0.0.1",
                        port=8090, status="verified", capabilities=features)
        return find(evaluate(target, connector, SCENARIOS.list()), "response:suspend_test_account")

    assert check(["login_endpoint", "protected_resource", "rate_limit_control", "telemetry_feed_v1"]).status \
        == "unsupported"
    assert check(["login_endpoint", "protected_resource", "rate_limit_control", "account_control",
                  "telemetry_feed_v1"]).status == "supported"


# ======================================================================= the real ShopCloud, over HTTP
@pytest.fixture
def shop_client(tmp_path):
    shop = create_shop(db_path=str(tmp_path / "shop.db"), lab_token="token-for-tests")
    with TestClient(shop, base_url="http://shop.test") as http:
        yield HttpTargetClient("http://shop.test", "token-for-tests", http=http)


def context(client):
    return ActionContext(lab_id="lab-1", lab_name="lab", target_name="shopcloud", registered=False, client=client)


def test_the_adapter_against_the_real_shopcloud(shop_client):
    adapter, spec = ShopCloudAccountAdapter(), get_spec("suspend_test_account")
    parameters, ctx = {"username": "lab_restricted"}, context(shop_client)
    assert shop_client.login("lab_restricted", "lab-restricted-pass").ok  # an active session

    before = adapter.capture_state(spec, parameters, ctx)
    assert before == {"account": {"username": "lab_restricted", "disabled": False, "active_sessions": 1}}
    preview = adapter.preview(spec, parameters, ctx)
    assert preview["current_state"] == "enabled, 1 active session(s)"

    executed = adapter.execute(spec, parameters, ctx)
    assert executed["target_saved"]["disabled"] is True and executed["target_saved"]["sessions_revoked"] == 1
    verified = adapter.verify(spec, parameters, ctx)
    assert verified.outcome == PASSED, verified.detail
    assert not shop_client.login("lab_restricted", "lab-restricted-pass").ok  # the real password is refused too

    adapter.rollback(spec, parameters, before, ctx)
    restored = adapter.verify_rollback(spec, parameters, before, ctx)
    assert restored.outcome == PASSED and restored.detail["probe"]["status"] == 401
    assert shop_client.login("lab_restricted", "lab-restricted-pass").ok


def test_verification_fails_on_the_real_shopcloud_when_nothing_was_suspended(shop_client):
    adapter, spec = ShopCloudAccountAdapter(), get_spec("suspend_test_account")
    outcome = adapter.verify(spec, {"username": "lab_restricted"}, context(shop_client))
    assert outcome.outcome == FAILED and outcome.detail["received"]["login_status"] == 401


def test_the_real_shopcloud_refuses_accounts_that_are_not_test_accounts(shop_client):
    from app.lab_manager.target import TargetError

    with pytest.raises(TargetError, match="404"):
        shop_client.set_account_disabled("admin", True)
