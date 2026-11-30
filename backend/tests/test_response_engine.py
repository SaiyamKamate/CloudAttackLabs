"""Phase 3: the response engine (app/response/).

Plans, previews, approval policies (separation of duties, overrides, two
approvals, expiry), the execution guard (resource locks, limits, drift),
verification outcomes, explicit rollback with verification, recommendations,
multi-action plans, recovery after a crash, and the API. No Docker: the fake lab
and fake ShopCloud from conftest, and a small fake for the container adapter.
"""
import json
import sys
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.lab_manager.container import ContainerInfo, TargetRefused  # noqa: E402
from app.lab_manager.target import LoginResult  # noqa: E402
from app.models import (  # noqa: E402
    Alert, AuditLog, Incident, IncidentRiskAssessment, Lab, ResponseAction, ResponseAttempt, ResponsePlan,
    ResponseResourceLock,
)
from app.response import adapters as adapters_module  # noqa: E402
from app.response import catalog as catalog_module  # noqa: E402
from app.response import engine as engine_module  # noqa: E402
from app.response.adapters import (  # noqa: E402
    FAILED, PASSED, ActionContext, DockerTestContainerAdapter, Outcome, ResponseAdapter,
)
from app.response.catalog import CATALOG, ActionSpec, VerificationPolicy, get_spec  # noqa: E402
from app.response.engine import ResponseEngine, recover_interrupted  # noqa: E402
from app.response.errors import ResponseRefused  # noqa: E402
from app.response.plans import derive_plan_status  # noqa: E402
from app.response.policy import DEFAULT_POLICY_FILE, ResponsePolicyError, load_policy  # noqa: E402
from app.response.router import get_policy  # noqa: E402
from app.scenario_engine.engine import ScenarioEngine  # noqa: E402

from conftest import as_user  # noqa: E402
from test_container_scenario import LAB_PROJECT, ROLE, compose_labels  # noqa: E402
from test_responses_api import audit_actions, request_response, seeded  # noqa: E402,F401

API = "/api/v1"
POLICY = load_policy(DEFAULT_POLICY_FILE)
SCENARIOS = ScenarioEngine(ROOT / "scenarios", {"shopcloud"})


def approve(client, response_id, **body):
    return client.post(f"{API}/responses/{response_id}/approve", json=body or None)


def policy_from(tmp_path, text: str):
    path = tmp_path / "policy.yaml"
    path.write_text(text, encoding="utf-8")
    return load_policy(path)


def shipped_text() -> str:
    return DEFAULT_POLICY_FILE.read_text(encoding="utf-8")


def use_policy(app, monkeypatch, policy):
    """Make every engine (new endpoints and the original approve/reject) use this policy."""
    app.dependency_overrides[get_policy] = lambda: policy
    monkeypatch.setattr(engine_module, "get_response_policy", lambda: policy)


def second_incident(db, seeded):
    """Another incident in the same lab and run (the same ShopCloud rate limit)."""
    incident = Incident(lab_id=uuid.UUID(seeded["lab_id"]), run_id=uuid.UUID(seeded["run_id"]), title="second")
    db.add_all([incident, Alert(rule_id="repeated_failed_logins", severity="medium", title="again",
                                description="x", lab_id=incident.lab_id, run_id=incident.run_id, event_count=20,
                                incident=incident)])
    db.commit()
    return {**seeded, "incident_id": str(incident.id)}


def risk_triggers(db, incident_id):
    db.expire_all()
    return [(r.trigger, r.score) for r in db.scalars(
        select(IncidentRiskAssessment).where(IncidentRiskAssessment.incident_id == uuid.UUID(incident_id))
        .order_by(IncidentRiskAssessment.assessed_at, IncidentRiskAssessment.id))]


# ======================================================================= catalog and policy
def test_the_shipped_policy_is_valid_and_disruptive_actions_need_separation_of_duties():
    assert POLICY.version == "1.0"
    assert POLICY.approval_for(False).separation_of_duties is False
    strict = POLICY.approval_for(True)
    assert (strict.separation_of_duties, strict.approvals_required, strict.expires_after_minutes) == (True, 1, 30)
    assert all(spec.disruptive and spec.reversible for spec in CATALOG.values())
    assert {r.id for r in POLICY.recommendations} == {"brute_force_rate_limit", "suspicious_process_stop"}


BROKEN = {
    "unknown action": ("action: temporary_rate_limit\n", "action: reboot_everything\n", "unknown action"),
    "bad parameters": ("{max_attempts: 5, window_seconds: 60}", "{max_attempts: 500, window_seconds: 60}",
                       "max_attempts"),
    "three approvals": ("approvals_required: 1", "approvals_required: 3", "less than or equal to 2"),
    "unknown key": ("limits:\n", "surprise: true\nlimits:\n", "surprise"),
    "duplicate rule id": ("id: suspicious_process_stop", "id: brute_force_rate_limit", "used twice"),
}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_an_invalid_policy_is_refused_with_the_reason(tmp_path, case):
    old, new, expected = BROKEN[case]
    text = shipped_text()
    assert old in text
    with pytest.raises(ResponsePolicyError) as error:
        policy_from(tmp_path, text.replace(old, new, 1))
    assert expected in str(error.value)


def test_the_catalog_bounds_every_parameter():
    spec = get_spec("temporary_rate_limit")
    assert spec.validate_parameters({"max_attempts": 5, "window_seconds": 60}) == {"max_attempts": 5, "window_seconds": 60}
    for bad in ({"max_attempts": 0, "window_seconds": 60}, {"max_attempts": 5}, {"max_attempts": "5", "window_seconds": 60},
                {"max_attempts": 5, "window_seconds": 60, "target": "http://x"}):
        with pytest.raises(ResponseRefused):
            spec.validate_parameters(bad)
    with pytest.raises(ResponseRefused):
        get_spec("stop_container").validate_parameters({"container_id": "anything"})
    with pytest.raises(ResponseRefused):
        get_spec("isolate_container")


@pytest.mark.parametrize("statuses, expected", [
    (["proposed"], "draft"),
    (["pending_approval"], "pending_approval"),
    (["approved"], "in_progress"),
    (["verified", "pending_approval"], "in_progress"),
    (["verified"], "completed"),
    (["verified", "reverted", "rolled_back"], "completed"),
    (["verified", "failed"], "partially_completed"),
    (["verified", "inconclusive"], "partially_completed"),
    (["verified", "skipped"], "partially_completed"),
    (["verified", "rejected"], "partially_completed"),
    (["failed", "skipped"], "failed"),
    (["inconclusive"], "failed"),
    (["rejected", "rejected"], "rejected"),
    (["expired"], "cancelled"),
    (["cancelled"], "cancelled"),
])
def test_a_plans_status_is_derived_and_one_failure_never_reads_as_success(statuses, expected):
    assert derive_plan_status(statuses) == expected


# ======================================================================= preview and approval
def test_a_request_is_previewed_before_approval_and_changes_nothing(client, seeded, target, db):
    body = request_response(client, seeded).json()
    assert body["status"] == "pending_approval" and body["plan_id"] and body["sequence"] == 1
    assert body["requested_by"] == "test-admin"
    assert body["adapter"] == "shopcloud_rate_limit"
    assert body["resource_key"] == f"shopcloud:{seeded['lab_id']}:rate_limit"
    impact = body["impact"]
    for key in ("resource", "current_state", "change", "security_benefit", "operational_impact", "reversible",
                "rollback", "required_permissions", "prerequisites", "verification", "approval"):
        assert impact[key] not in (None, ""), key
    assert impact["current_state"].startswith("enabled: False")
    assert "at most 5 login attempts per 60 seconds" in impact["change"]
    assert impact["approval"] == {"approvals_required": 1, "separation_of_duties": True, "expires_after_minutes": 30}
    assert len(body["impact_fingerprint"]) == 64
    requested = datetime.fromisoformat(body["requested_at"])
    assert datetime.fromisoformat(body["expires_at"]) - requested == timedelta(minutes=30)
    assert target.rate_limit_calls == [] and target.logins == []  # the preview only read the setting
    plan = client.get(f"{API}/plans/{body['plan_id']}").json()
    assert plan["status"] == "pending_approval" and [a["id"] for a in plan["actions"]] == [body["id"]]


def test_an_admin_approving_their_own_request_is_an_audited_override(client, seeded, db):
    body = request_response(client, seeded).json()
    done = approve(client, body["id"], reason="single-person lab").json()
    assert done["status"] == "verified"
    assert [(a["decision"], a["decided_by"], a["role"], a["reason"]) for a in done["approvals"]] == [
        ("overridden", "test-admin", "admin", "single-person lab")]
    row = db.scalars(select(AuditLog).where(AuditLog.action == "response.approved")).one()
    assert row.detail["decision"] == "overridden" and row.detail["requested_by"] == "test-admin"
    assert row.detail["reason"] == "single-person lab"


def test_separation_of_duties_stops_an_approver_approving_their_own_request(client, app, seeded, target):
    as_user(app, role="approver", username="anna")
    body = request_response(client, seeded).json()
    refused = approve(client, body["id"])
    assert refused.status_code == 403 and refused.json()["error"] == "separation_of_duties"
    assert target.rate_limit_calls == []
    as_user(app, role="approver", username="bob")
    done = approve(client, body["id"]).json()
    assert done["status"] == "verified"
    assert [(a["decision"], a["decided_by"]) for a in done["approvals"]] == [("approved", "bob")]


def test_a_two_person_policy_needs_two_different_approvers(client, app, seeded, target, tmp_path, monkeypatch):
    use_policy(app, monkeypatch, policy_from(tmp_path, shipped_text().replace("approvals_required: 1", "approvals_required: 2")))
    as_user(app, role="operator", username="otto")
    body = request_response(client, seeded).json()
    as_user(app, role="approver", username="bob")
    first = approve(client, body["id"]).json()
    assert first["status"] == "pending_approval" and len(first["approvals"]) == 1
    assert target.rate_limit_calls == []
    again = approve(client, body["id"])
    assert again.status_code == 409 and again.json()["error"] == "already_approved"
    as_user(app, role="approver", username="carl")
    assert approve(client, body["id"]).json()["status"] == "verified"


def test_a_request_not_approved_in_time_expires(client, seeded, db, target):
    body = request_response(client, seeded).json()
    row = db.get(ResponseAction, uuid.UUID(body["id"]))
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    refused = approve(client, body["id"])
    assert refused.status_code == 409 and refused.json()["error"] == "approval_expired"
    assert client.get(f"{API}/responses/{body['id']}").json()["status"] == "expired"
    assert "response.approval_expired" in audit_actions(db, body["id"])
    assert target.rate_limit_calls == []
    assert request_response(client, seeded).status_code == 201  # a fresh request is allowed


def test_a_rejection_records_its_reason(client, seeded, db):
    body = request_response(client, seeded).json()
    done = client.post(f"{API}/responses/{body['id']}/reject", json={"reason": "not during the demo"}).json()
    assert done["status"] == "rejected"
    assert [(a["decision"], a["reason"]) for a in done["approvals"]] == [("rejected", "not during the demo")]
    assert client.get(f"{API}/plans/{body['plan_id']}").json()["status"] == "rejected"


def test_an_action_changed_since_its_preview_is_refused(client, seeded, db, target):
    body = request_response(client, seeded).json()
    row = db.get(ResponseAction, uuid.UUID(body["id"]))
    row.parameters = {"max_attempts": 1, "window_seconds": 3600}
    db.commit()
    refused = approve(client, body["id"])
    assert refused.status_code == 409 and refused.json()["error"] == "response_out_of_date"
    assert target.rate_limit_calls == []


# ======================================================================= guard
def test_one_rate_limit_in_effect_per_shopcloud(client, seeded, db, target):
    other = second_incident(db, seeded)
    first = request_response(client, seeded).json()
    assert approve(client, first["id"]).json()["status"] == "verified"
    waiting = request_response(client, other).json()
    busy = approve(client, waiting["id"])
    assert busy.status_code == 409 and busy.json()["error"] == "resource_busy"
    assert first["id"] in busy.json()["detail"]
    assert len(target.rate_limit_calls) == 1
    # Cleanup undoes the first one and frees the lock; the second can then run.
    assert client.post(f"{API}/runs/{seeded['run_id']}/cleanup").status_code == 200
    assert db.get(ResponseResourceLock, f"shopcloud:{seeded['lab_id']}:rate_limit") is None
    assert approve(client, waiting["id"]).json()["status"] == "verified"


def test_executions_per_incident_are_limited(client, app, seeded, tmp_path, monkeypatch):
    use_policy(app, monkeypatch, policy_from(tmp_path, shipped_text().replace(
        "max_executions_per_incident_per_hour: 5", "max_executions_per_incident_per_hour: 1")))
    first = request_response(client, seeded).json()
    assert approve(client, first["id"]).json()["status"] == "verified"
    assert client.post(f"{API}/responses/{first['id']}/rollback", json={"reason": "test"}).json()["status"] == "rolled_back"
    second = request_response(client, seeded).json()
    refused = approve(client, second["id"])
    assert refused.status_code == 409 and refused.json()["error"] == "execution_limit"


# ======================================================================= execution and verification
def test_execution_captures_the_state_and_records_every_attempt(client, seeded, db, target):
    body = request_response(client, seeded).json()
    done = approve(client, body["id"]).json()
    assert done["pre_state"] == {"rate_limit": {"enabled": False, "max_attempts": 5, "window_seconds": 60}}
    assert [(a["kind"], a["outcome"]) for a in done["attempts"]] == [("execute", "succeeded"), ("verify", "passed")]
    assert done["attempts"][0]["result"]["sent"] == {"enabled": True, "max_attempts": 5, "window_seconds": 60}
    lock = db.get(ResponseResourceLock, done["resource_key"])
    assert lock is not None and str(lock.action_id) == body["id"]
    assert client.get(f"{API}/plans/{body['plan_id']}").json()["status"] == "completed"


def test_an_unanswered_verification_is_inconclusive_and_does_not_lower_risk(client, seeded, db, target, monkeypatch):
    body = request_response(client, seeded).json()
    real_login = target.login
    monkeypatch.setattr(target, "login", lambda u, p: LoginResult(ok=False, error="ReadTimeout"))
    done = approve(client, body["id"]).json()
    assert done["status"] == "inconclusive"
    assert done["attempts"][-1]["outcome"] == "inconclusive"
    assert ("response_verified", 40) not in risk_triggers(db, seeded["incident_id"])
    assert db.get(ResponseResourceLock, done["resource_key"]) is not None  # it may be in effect
    assert client.get(f"{API}/plans/{body['plan_id']}").json()["status"] == "failed"
    # Checking again once the target answers: verified, and only now the risk drops.
    monkeypatch.setattr(target, "login", real_login)
    again = client.post(f"{API}/responses/{body['id']}/reverify").json()
    assert again["status"] == "verified"
    assert risk_triggers(db, seeded["incident_id"])[-1] == ("response_verified", 40)
    assert client.get(f"{API}/plans/{body['plan_id']}").json()["status"] == "completed"


def test_reverify_needs_the_operator_role_and_an_applied_action(client, app, seeded):
    body = request_response(client, seeded).json()
    refused = client.post(f"{API}/responses/{body['id']}/reverify")
    assert refused.status_code == 409 and refused.json()["error"] == "not_verifiable"
    as_user(app, role="viewer", username="vera")
    assert client.post(f"{API}/responses/{body['id']}/reverify").status_code == 403


def test_approve_without_waiting_returns_once_approved(db, seeded, target, adapter):
    started = []
    engine = ResponseEngine(db, SCENARIOS, {"shopcloud": target}, lab_adapter=adapter, policy=POLICY,
                            actor="ops-admin")
    engine.role = "admin"
    row = engine.request_from_scenario(uuid.UUID(seeded["incident_id"]))
    result = engine.approve(row.id, wait=False, runner=started.append)
    assert result.status == "approved" and started == [row.id]
    assert target.rate_limit_calls == []


# ======================================================================= rollback
def test_rollback_restores_the_captured_setting_and_verifies_it(client, seeded, db, target):
    body = request_response(client, seeded).json()
    approve(client, body["id"])
    assert target.rate_limit["enabled"] is True
    done = client.post(f"{API}/responses/{body['id']}/rollback", json={"reason": "demo finished"}).json()
    assert done["status"] == "rolled_back"
    assert target.rate_limit == {"enabled": False, "max_attempts": 5, "window_seconds": 60}
    assert done["rollback_result"]["verified"] is True
    assert [(a["kind"], a["outcome"]) for a in done["attempts"]][-2:] == [("rollback", "succeeded"),
                                                                           ("verify_rollback", "passed")]
    assert done["attempts"][-1]["result"]["probe"]["status"] == 401  # a wrong login is no longer refused with 429
    assert db.get(ResponseResourceLock, done["resource_key"]) is None
    triggers = risk_triggers(db, seeded["incident_id"])
    assert triggers[-2:] == [("response_verified", 40), ("response_rolled_back", 60)]
    explanation = client.get(f"{API}/incidents/{seeded['incident_id']}").json()["risk_explanation"]
    assert "reverted by rollback by test-admin" in explanation
    timeline = [t["type"] for t in client.get(f"{API}/incidents/{seeded['incident_id']}").json()["timeline"]]
    assert timeline[-2:] == ["response_rollback_requested", "response_rolled_back"]


def test_rollback_needs_a_reason_and_the_approver_role(client, app, seeded):
    body = request_response(client, seeded).json()
    approve(client, body["id"])
    missing = client.post(f"{API}/responses/{body['id']}/rollback", json={})
    assert missing.status_code == 422 and missing.json()["error"] == "reason_required"
    as_user(app, role="operator", username="otto")
    assert client.post(f"{API}/responses/{body['id']}/rollback", json={"reason": "x"}).status_code == 403


def test_a_rollback_that_cannot_be_confirmed_never_claims_success(client, seeded, db, target):
    body = request_response(client, seeded).json()
    approve(client, body["id"])
    target.fail_rate_limit = True
    done = client.post(f"{API}/responses/{body['id']}/rollback", json={"reason": "try"}).json()
    assert done["status"] == "rollback_failed" and done["rollback_result"]["verified"] is False
    assert db.get(ResponseResourceLock, done["resource_key"]) is not None  # still counted as in effect
    assert risk_triggers(db, seeded["incident_id"])[-1] == ("response_verified", 40)  # risk unchanged


def test_rollback_is_refused_without_a_captured_state(client, seeded, db):
    body = request_response(client, seeded).json()
    approve(client, body["id"])
    row = db.get(ResponseAction, uuid.UUID(body["id"]))
    row.pre_state = {"captured": False, "error": "target did not answer"}
    db.commit()
    refused = client.post(f"{API}/responses/{body['id']}/rollback", json={"reason": "x"})
    assert refused.status_code == 409 and refused.json()["error"] == "rollback_state_unknown"


def test_cleanup_checks_the_baseline_when_it_reverts(client, seeded, db):
    body = request_response(client, seeded).json()
    approve(client, body["id"])
    assert client.post(f"{API}/runs/{seeded['run_id']}/cleanup").status_code == 200
    done = client.get(f"{API}/responses/{body['id']}").json()
    assert done["status"] == "reverted"
    assert done["rollback_result"]["by"] == "cleanup:manual" and done["rollback_result"]["verified"] is True
    assert done["attempts"][-1]["kind"] == "verify_rollback" and done["attempts"][-1]["outcome"] == "passed"
    assert db.get(ResponseResourceLock, done["resource_key"]) is None


# ======================================================================= recommendations and plans
def test_recommendations_explain_themselves_and_never_execute(client, app, seeded, target, db):
    incident = db.get(Incident, uuid.UUID(seeded["incident_id"]))
    incident.risk_score, incident.risk_level = 60, "high"  # the policy rule needs at least medium
    db.commit()
    recs = client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()
    assert [r["action"] for r in recs] == ["temporary_rate_limit"]
    rec = recs[0]
    assert (rec["rule_id"], rec["priority"], rec["blocked_reason"]) == ("scenario_response", 100, None)
    assert "The scenario 'authentication_abuse' defines this response." in rec["reason"]
    assert "Repeated failed logins from one source" in rec["reason"]  # the policy rule, merged
    assert rec["evidence"]["alert_ids"] == [seeded["alert_id"]]
    assert rec["evidence"]["rule_ids"] == ["repeated_failed_logins"]
    assert rec["reversible"] is True and rec["requires_approval"] is True and rec["benefit"] and rec["side_effects"]
    assert target.rate_limit_calls == [] and target.logins == []
    latest = client.get(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()
    assert [(r["id"], r["reason"]) for r in latest] == [(r["id"], r["reason"]) for r in recs]
    as_user(app, role="viewer", username="vera")
    assert client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").status_code == 403


def test_a_recommendation_says_why_it_cannot_run(client, seeded, db):
    lab = db.get(Lab, uuid.UUID(seeded["lab_id"]))
    lab.status = "stopped"
    db.commit()
    rec = client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()[0]
    assert "start it before approving" in rec["blocked_reason"]
    created = client.post(f"{API}/incidents/{seeded['incident_id']}/plans", json={"recommendation_ids": [rec["id"]]})
    assert created.status_code == 409 and created.json()["error"] == "recommendation_blocked"


def test_an_action_already_in_effect_is_not_recommended_again(client, seeded):
    body = request_response(client, seeded).json()
    approve(client, body["id"])
    rec = client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()[0]
    assert rec["blocked_reason"].startswith("already in effect")


def test_a_stale_recommendation_cannot_start_a_second_plan_for_an_action_in_effect(client, seeded):
    rec = client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()[0]
    assert rec["blocked_reason"] is None
    body = request_response(client, seeded).json()  # the same action, by another path
    approve(client, body["id"])
    stale = client.post(f"{API}/incidents/{seeded['incident_id']}/plans", json={"recommendation_ids": [rec["id"]]})
    assert stale.status_code == 409 and stale.json()["error"] == "already_in_effect"


def test_a_plan_from_recommendations_runs_after_submit_and_approval(client, seeded, target):
    rec = client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()[0]
    plan = client.post(f"{API}/incidents/{seeded['incident_id']}/plans", json={"recommendation_ids": [rec["id"]]}).json()
    assert plan["status"] == "draft" and plan["actions"][0]["status"] == "proposed"
    assert plan["actions"][0]["impact_fingerprint"] is None  # not previewed yet
    submitted = client.post(f"{API}/plans/{plan['id']}/submit").json()
    assert submitted["status"] == "pending_approval" and submitted["actions"][0]["impact"]["change"]
    assert target.rate_limit_calls == []
    done = client.post(f"{API}/plans/{plan['id']}/approve", json={"reason": "go"}).json()
    assert done["status"] == "completed" and done["actions"][0]["status"] == "verified"
    assert done["actions"][0]["impact"]["source"]["rule_id"] == "scenario_response"


def test_plan_rules(client, app, seeded):
    rec = client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()[0]
    plan = client.post(f"{API}/incidents/{seeded['incident_id']}/plans", json={"recommendation_ids": [rec["id"]]}).json()
    again = client.post(f"{API}/incidents/{seeded['incident_id']}/plans", json={"recommendation_ids": [rec["id"]]})
    assert again.status_code == 409 and again.json()["error"] == "plan_already_open"
    legacy = request_response(client, seeded)
    assert legacy.status_code == 409 and legacy.json()["error"] == "plan_already_open"
    client.post(f"{API}/plans/{plan['id']}/submit")
    no_reason = client.post(f"{API}/plans/{plan['id']}/reject", json={})
    assert no_reason.status_code == 422 and no_reason.json()["error"] == "reason_required"
    as_user(app, role="operator", username="otto")
    assert client.post(f"{API}/plans/{plan['id']}/cancel", json={}).status_code == 403  # not the creator
    as_user(app)
    cancelled = client.post(f"{API}/plans/{plan['id']}/cancel", json={"reason": "wrong incident"}).json()
    assert cancelled["status"] == "cancelled" and cancelled["cancel_reason"] == "wrong incident"
    assert cancelled["actions"][0]["status"] == "cancelled"
    assert request_response(client, seeded).status_code == 201  # nothing open any more


class _ProbeAdapter(ResponseAdapter):
    """A test-only adapter: changes nothing outside the test, verifies as told."""

    kind = "test_probe"
    actions = ("test_probe",)
    outcome = PASSED

    def resource_key(self, spec, parameters, ctx):
        return f"test:{ctx.lab_id}:probe"

    def target_ref(self, spec, parameters, ctx):
        return {"lab_id": ctx.lab_id}

    def validate(self, spec, parameters, ctx):
        pass

    def capture_state(self, spec, parameters, ctx):
        return {"probe": "off"}

    def preview(self, spec, parameters, ctx):
        return {"resource": "a test probe", "current_state": "off", "change": "switch the probe on", "request": "none"}

    def execute(self, spec, parameters, ctx):
        return {"request": "probe on"}

    def verify(self, spec, parameters, ctx):
        return Outcome(type(self).outcome, {"check": "probe"})

    def rollback(self, spec, parameters, pre_state, ctx):
        return {"request": "probe off"}

    def verify_rollback(self, spec, parameters, pre_state, ctx):
        return Outcome(PASSED, {"check": "probe off"})


@pytest.fixture
def probe(app, monkeypatch, tmp_path):
    """A second action (test_probe) recommended for repeated failed logins, after the rate limit."""
    spec = ActionSpec(action="test_probe", adapter="test_probe", title="Test probe", disruptive=False, reversible=True,
                      benefit="test", side_effects="none", verification=VerificationPolicy(check="probe"),
                      validate_parameters=lambda p: {})
    monkeypatch.setitem(catalog_module.CATALOG, "test_probe", spec)
    monkeypatch.setitem(adapters_module.ADAPTERS, "test_probe", _ProbeAdapter())
    monkeypatch.setattr(_ProbeAdapter, "outcome", PASSED)
    text = shipped_text() + (
        "  - id: test_probe_rule\n    rule_ids: [repeated_failed_logins]\n    action: test_probe\n"
        "    parameters: {}\n    priority: 10\n    reason: \"A test-only second action for plans.\"\n")
    use_policy(app, monkeypatch, policy_from(tmp_path, text))
    return _ProbeAdapter


def two_action_plan(client, seeded):
    recs = client.post(f"{API}/incidents/{seeded['incident_id']}/recommendations").json()
    assert [r["action"] for r in recs] == ["temporary_rate_limit", "test_probe"]
    plan = client.post(f"{API}/incidents/{seeded['incident_id']}/plans",
                       json={"recommendation_ids": [r["id"] for r in recs]}).json()
    return client.post(f"{API}/plans/{plan['id']}/submit").json()


def test_a_plans_actions_run_in_order(client, seeded, probe):
    plan = two_action_plan(client, seeded)
    first, second = plan["actions"]
    assert second["depends_on"] == [first["id"]]
    early = approve(client, second["id"])
    assert early.status_code == 409 and early.json()["error"] == "earlier_action_pending"
    done = client.post(f"{API}/plans/{plan['id']}/approve").json()
    assert [a["status"] for a in done["actions"]] == ["verified", "verified"] and done["status"] == "completed"


def test_a_failed_action_makes_the_plan_partially_completed(client, seeded, probe):
    probe.outcome = FAILED
    plan = two_action_plan(client, seeded)
    done = client.post(f"{API}/plans/{plan['id']}/approve").json()
    assert [a["status"] for a in done["actions"]] == ["verified", "failed"]
    assert done["status"] == "partially_completed"


def test_a_failed_first_action_skips_the_rest(client, seeded, target, probe, db):
    target.applies_limit = False
    plan = two_action_plan(client, seeded)
    done = client.post(f"{API}/plans/{plan['id']}/approve").json()
    assert [a["status"] for a in done["actions"]] == ["failed", "skipped"] and done["status"] == "failed"
    assert "response.skipped" in audit_actions(db, done["actions"][1]["id"])


# ======================================================================= recovery, list, policy
def test_an_interrupted_attempt_becomes_inconclusive_at_start_up(db, seeded, target, adapter):
    engine = ResponseEngine(db, SCENARIOS, {"shopcloud": target}, lab_adapter=adapter, policy=POLICY, actor="ada")
    engine.role = "admin"
    interrupted = engine.request_from_scenario(uuid.UUID(seeded["incident_id"]))
    engine.approve(interrupted.id, wait=False, runner=lambda _id: None)
    db.add(ResponseAttempt(action_id=interrupted.id, kind="execute", actor="ada"))  # never finished
    db.commit()
    touched = recover_interrupted(db)
    assert [(r.id, r.status) for r in touched] == [(interrupted.id, "inconclusive")]
    attempt = db.scalars(select(ResponseAttempt).where(ResponseAttempt.action_id == interrupted.id)).one()
    assert attempt.outcome == "interrupted" and attempt.finished_at is not None


def test_an_approved_action_that_never_started_is_failed_at_start_up(db, seeded, target, adapter):
    engine = ResponseEngine(db, SCENARIOS, {"shopcloud": target}, lab_adapter=adapter, policy=POLICY, actor="ada")
    engine.role = "admin"
    row = engine.request_from_scenario(uuid.UUID(seeded["incident_id"]))
    engine.approve(row.id, wait=False, runner=lambda _id: None)
    assert db.get(ResponseResourceLock, row.resource_key) is not None
    recover_interrupted(db)
    db.refresh(row)
    assert row.status == "failed" and db.get(ResponseResourceLock, row.resource_key) is None


def test_list_and_policy_endpoints(client, seeded, db):
    body = request_response(client, seeded).json()
    listed = client.get(f"{API}/responses", params={"status": "pending_approval"}).json()
    assert [r["id"] for r in listed] == [body["id"]]
    assert client.get(f"{API}/responses", params={"incident_id": str(uuid.uuid4())}).json() == []
    policy = client.get(f"{API}/response/policy").json()
    assert policy["version"] == "1.0" and policy["source"].startswith("built-in")
    actions = {a["action"]: a for a in policy["actions"]}
    assert actions["stop_container"]["effective_approval"]["separation_of_duties"] is True


def test_no_secret_reaches_a_response_record_or_its_audit(client, seeded, db, app):
    from app.config import get_settings
    body = request_response(client, seeded).json()
    approve(client, body["id"])
    client.post(f"{API}/responses/{body['id']}/rollback", json={"reason": "x"})
    token = get_settings().lab_control_token
    record = json.dumps(client.get(f"{API}/responses/{body['id']}").json())
    audit = json.dumps([r.detail for r in db.scalars(select(AuditLog))], default=str)
    for text in (record, audit):
        assert token not in text and "X-Lab-Token" not in text


# ======================================================================= the container adapter
class _Containers:
    """Just enough of a lab adapter for stop, inspect and start."""

    project = LAB_PROJECT

    def __init__(self):
        self.containers = {
            "t" * 64: ContainerInfo(id="t" * 64, name="cloudattacklab-lab-test_container-1", running=True,
                                    labels=compose_labels(LAB_PROJECT, "test_container", **ROLE)),
            "s" * 64: ContainerInfo(id="s" * 64, name="cloudattacklab-lab-shopcloud-1", running=True,
                                    labels=compose_labels(LAB_PROJECT, "shopcloud")),
        }

    def inspect(self, container):
        return self.containers[container]

    def stop_test_container(self, container):
        from app.lab_manager.container import check_test_container
        info = self.inspect(container)
        check_test_container(info, self.project)
        self.containers[container] = replace(info, running=False)
        return info

    def start_test_container(self, container):
        from app.lab_manager.container import check_test_container
        info = self.inspect(container)
        check_test_container(info, self.project)
        self.containers[container] = replace(info, running=True)
        return info


def test_the_container_adapter_stops_verifies_and_restores_only_the_test_container():
    lab = _Containers()
    spec = get_spec("stop_container")
    adapter = DockerTestContainerAdapter()
    ctx = ActionContext(lab_id="l", lab_name="lab", target_name="test_container", registered=False,
                        lab_adapter=lab, container_id="t" * 64, sleep=lambda _s: None)
    adapter.validate(spec, {}, ctx)
    state = adapter.capture_state(spec, {}, ctx)
    assert state == {"container": {"id": "t" * 64, "name": "cloudattacklab-lab-test_container-1", "running": True}}
    adapter.execute(spec, {}, ctx)
    assert adapter.verify(spec, {}, ctx).outcome == PASSED
    adapter.rollback(spec, {}, state, ctx)
    assert adapter.verify_rollback(spec, {}, state, ctx).outcome == PASSED
    with pytest.raises(ResponseRefused):
        adapter.rollback(spec, {}, {"container": {"running": False}}, ctx)
    shop = replace(ctx, container_id="s" * 64)
    with pytest.raises(ResponseRefused) as refused:
        adapter.validate(spec, {}, shop)
    assert refused.value.error == "target_refused"
    with pytest.raises((ResponseRefused, TargetRefused)):
        adapter.execute(spec, {}, shop)
    assert lab.containers["s" * 64].running is True  # ShopCloud was never stopped
