"""D4 phase 4: the IAM quarantine response through the existing response lifecycle.

Same stateful fake AWS as test_cloud_scenario: IAM enforces the template policies for
each platform role (so the responder can attach or detach AWSDenyAll and nothing else),
the lab role's probes are evaluated from its live policies, and every write is a
CloudTrail event. No AWS call, credential or profile is involved.
"""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cloud_lab import constants as c
from app.cloud_lab import policies as p
from app.models import AuditLog, CloudExperimentAuthorization, Incident, ResponseAction, ScenarioRun
from app.response.aws_adapter import AwsIamQuarantineAdapter
from app.response.catalog import get_spec
from app.response.errors import ResponseRefused
from conftest import as_user
from iam_eval import AwsError
from test_cloud_scenario import (  # noqa: F401  (fixtures)
    ACCOUNT, API, _clear_active_labs, aws, aws_settings, env, file_engine, grant, start, wait,
)

QUARANTINE = (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN)
BASELINE = {"P1": "allow", "P2": "deny", "P3": "deny"}
MARKER = {"P1": "allow", "P2": "allow", "P3": "deny"}
DENIED = {"P1": "deny", "P2": "deny", "P3": "deny"}
REASON = {"reason": "contain the unauthorized marker policy"}


# --- helpers ------------------------------------------------------------------------------
def completed_run(env, authorization=None):
    authorization = authorization or grant(env)
    env["authorization"] = authorization  # max_runs 2: one more run is possible with it
    run = wait(env, start(env, authorization).json()["id"])
    assert run["status"] == "completed", run["error"]
    return run, authorization


def incident_of(env, run):
    (incident,) = env["client"].get(f"{API}/incidents", params={"run_id": run["id"]}).json()
    return incident


def request(env, incident, user="operator-carol", role="operator"):
    as_user(env["app"], role, user)
    return env["client"].post(f"{API}/incidents/{incident['id']}/responses")


def approve(env, response_id, user="approver-dave", role="approver", body=REASON):
    as_user(env["app"], role, user)
    return env["client"].post(f"{API}/responses/{response_id}/approve", json=body)


def rollback(env, response_id, user="approver-dave", role="approver"):
    as_user(env["app"], role, user)
    return env["client"].post(f"{API}/responses/{response_id}/rollback", json={"reason": "false positive"})


def cleanup(env, run, user="operator-bob"):
    as_user(env["app"], "operator", user)
    return env["client"].post(f"{API}/runs/{run['id']}/cleanup")


def requested(env):
    """A completed run, its incident, and a pending quarantine requested by another operator."""
    run, authorization = completed_run(env)
    incident = incident_of(env, run)
    response = request(env, incident)
    assert response.status_code == 201, response.text
    return run, incident, response.json()


def contained(env):
    run, incident, row = requested(env)
    approved = approve(env, row["id"])
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "verified", approved.json()
    return run, incident, approved.json()


def writes(aws, role=None):
    return [(name, args) for name, args in aws.mutations()
            if name in ("attach_role_policy", "detach_role_policy")]


def attaches(aws):
    return [args for name, args in aws.mutations() if name == "attach_role_policy"]


def detaches(aws):
    return [args for name, args in aws.mutations() if name == "detach_role_policy"]


def baseline_untouched(aws):
    assert aws.state.managed[p.baseline_arn(ACCOUNT)] == p.baseline_document(ACCOUNT)
    assert (c.BASELINE_POLICY_NAME, p.baseline_arn(ACCOUNT)) in aws.state.attached
    for name, args in aws.mutations():
        assert args in ({"PolicyName": c.MARKER_POLICY_NAME}, {"PolicyArn": p.QUARANTINE_ARN}), (name, args)


def audit_rows(env, *actions):
    with Session(env["engine"]) as session:
        query = select(AuditLog).order_by(AuditLog.id)
        if actions:
            query = query.where(AuditLog.action.in_(actions))
        return list(session.scalars(query))


def nothing_identifying(text):
    assert ACCOUNT not in text and "arn:" not in text, text


def risk_factor(env, incident_id):
    body = env["client"].get(f"{API}/incidents/{incident_id}").json()
    return body["risk_score"], body["risk_explanation"]


def response_status(env, response_id):
    with Session(env["engine"]) as session:
        return session.get(ResponseAction, uuid.UUID(response_id)).status


def cleanup_state(env, run):
    return env["client"].get(f"{API}/runs/{run['id']}").json()["summary"]["cleanup"]


def set_response(env, response_id, **fields):
    with Session(env["engine"]) as session:
        row = session.get(ResponseAction, uuid.UUID(response_id))
        for key, value in fields.items():
            setattr(row, key, value)
        session.commit()


# --- 1. the incident, the run and its evidence ---------------------------------------------
def test_the_incident_is_linked_to_the_run_its_cloudtrail_evidence_and_the_fixed_response(env, aws):
    run, authorization = completed_run(env)
    incident = incident_of(env, run)
    assert incident["run_id"] == run["id"] and incident["lab_id"] == env["lab_id"]
    detail = env["client"].get(f"{API}/incidents/{incident['id']}").json()
    (alert,) = detail["alerts"]
    assert alert["rule_id"] == "suspicious_iam_policy_change"

    as_user(env["app"], "operator", "operator-carol")
    recommendations = env["client"].post(f"{API}/incidents/{incident['id']}/recommendations").json()
    (recommendation,) = [r for r in recommendations if r["action"] == "quarantine_iam_role"]
    assert recommendation["rule_id"] == "scenario_response" and recommendation["parameters"] == {}
    assert recommendation["blocked_reason"] is None and recommendation["requires_approval"] is True

    row = request(env, incident).json()
    assert (row["action"], row["status"], row["adapter"]) == ("quarantine_iam_role", "pending_approval",
                                                              "aws_iam_quarantine")
    with Session(env["engine"]) as session:
        events = [str(e.event_id) for e in session.get(Incident, uuid.UUID(incident["id"])).alerts[0].events]
    assert len(events) == 1
    target = row["target_ref"]
    assert target == {"lab_id": env["lab_id"], "lab": c.LAB_NAME, "role": "/cal-d4/cal-d4-lab",
                      "policy": "AWSDenyAll", "principal": "cal-d4-responder", "account": "********9012",
                      "authorization_id": authorization["id"], "run_id": run["id"], "evidence": sorted(events)}
    nothing_identifying(json.dumps(row))
    assert writes(aws) == []  # requesting changes nothing


def test_an_incident_without_a_successful_iam_change_in_its_evidence_cannot_be_quarantined(env, aws):
    run, _ = completed_run(env)
    incident = incident_of(env, run)
    with Session(env["engine"]) as session:
        for alert in session.get(Incident, uuid.UUID(incident["id"])).alerts:
            for event in alert.events:
                event.outcome = "failure"
        session.commit()
    response = request(env, incident)
    assert response.status_code == 409 and response.json()["error"] == "no_iam_evidence"
    assert writes(aws) == []


# --- 2. the adapter in the existing lifecycle -----------------------------------------------
def test_full_lifecycle_attaches_awsdenyall_verifies_it_and_lowers_the_risk(env, aws):
    run, incident, row = requested(env)
    score_before, _ = risk_factor(env, incident["id"])
    assert row["impact"]["change"].startswith("attach the AWS-managed policy AWSDenyAll")
    assert row["impact"]["reversible"] is True

    approved = approve(env, row["id"])
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert body["status"] == "verified"
    assert attaches(aws) == [{"PolicyArn": p.QUARANTINE_ARN}]
    assert aws.quarantined() and aws.state.inline.keys() == {c.MARKER_POLICY_NAME}  # the marker stays as evidence
    baseline_untouched(aws)
    # the attach was made by the responder, the only principal allowed to
    (attach,) = [e for e in aws.trail if e["eventName"] == "AttachRolePolicy"]
    assert attach["userIdentity"]["sessionContext"]["sessionIssuer"]["userName"] == "cal-d4-responder"

    assert body["pre_state"]["quarantine_attached"] is False and body["pre_state"]["marker_present"] is True
    assert body["pre_state"]["probes"] == MARKER and body["pre_state"]["read_as"] == "cal-d4-monitor"
    result = body["verification_result"]
    assert result["passed"] is True and result["read_as"] == "cal-d4-monitor"
    assert result["monitor_read"]["attached"] is True and result["probes"]["observed"] == DENIED
    assert [a["kind"] for a in body["attempts"]] == ["execute", "verify"]
    nothing_identifying(json.dumps(body))

    score_after, explanation = risk_factor(env, incident["id"])
    assert score_after == score_before - 20
    assert "a response action (quarantine_iam_role) was verified as working" in explanation
    assert "the AWS IAM lab's sandbox role" in explanation


def test_live_operations_are_off_by_default_and_no_aws_call_is_made(env, aws):
    run, _ = completed_run(env)
    incident = incident_of(env, run)
    calls = []
    env["aws_factory"] = lambda: calls.append("clients") or aws
    for switches in ({"live_operations": False}, {"enabled": False}):
        env["settings"] = env["settings"].__class__(**{**env["settings"].__dict__,
                                                      "aws_lab": aws_settings(**switches)})
        response = request(env, incident)
        assert response.status_code == 409
        assert response.json()["error"] in ("live_operations_disabled", "aws_lab_disabled")
    assert calls == [] and writes(aws) == []


def test_the_default_settings_keep_live_operations_off():
    from app.config import AwsLabSettings

    defaults = AwsLabSettings()
    assert defaults.enabled is False and defaults.live_operations is False


def test_no_request_can_name_a_role_a_policy_or_a_document(env, aws):
    run, _ = completed_run(env)
    incident = incident_of(env, run)
    as_user(env["app"], "operator", "operator-carol")
    hostile = {"action": "quarantine_iam_role", "role_name": "Admin",
               "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess", "policy_document": "{}"}
    row = env["client"].post(f"{API}/incidents/{incident['id']}/responses", json=hostile).json()
    assert row["parameters"] == {} and row["target_ref"]["role"] == "/cal-d4/cal-d4-lab"
    approve(env, row["id"], body={**REASON, **hostile})
    assert attaches(aws) == [{"PolicyArn": p.QUARANTINE_ARN}]
    with pytest.raises(ResponseRefused, match="takes no parameters"):
        get_spec("quarantine_iam_role").validate_parameters({"policy_arn": p.QUARANTINE_ARN})


def test_the_approver_sees_what_a_rollback_really_does(env, aws):
    from app.response.catalog import CATALOG

    _, _, row = requested(env)
    impact = row["impact"]
    assert impact["rollback"] == get_spec("quarantine_iam_role").rollback_summary
    assert "removes cal-d4-marker and proves it absent first" in impact["rollback"]
    assert "refused with nothing changed" in impact["rollback"] and "authorization still active" in impact["rollback"]
    assert "Does not restore the captured state" in impact["rollback"]
    assert "stays as evidence until a rollback or cleanup removes it" in impact["operational_impact"]
    assert "until cleanup." not in impact["operational_impact"]
    # Every other action keeps the generic text.
    assert [name for name, spec in CATALOG.items() if spec.rollback_summary] == ["quarantine_iam_role"]
    nothing_identifying(json.dumps(impact))


def test_a_role_already_quarantined_is_refused_and_never_owned(env, aws):
    run, _ = completed_run(env)
    aws.quarantine_now()  # someone else's AWSDenyAll
    response = request(env, incident_of(env, run))
    assert response.status_code == 409 and response.json()["error"] == "already_quarantined"
    assert writes(aws) == []


def test_awsdenyall_attached_by_someone_else_after_the_capture_is_left_to_them(env, aws, monkeypatch):
    run, incident, row = requested(env)
    original = AwsIamQuarantineAdapter.capture_state

    def capture_then_race(self, *args):
        state = original(self, *args)
        aws.quarantine_now()
        return state
    monkeypatch.setattr(AwsIamQuarantineAdapter, "capture_state", capture_then_race)
    body = approve(env, row["id"]).json()
    assert body["status"] == "failed" and body["verification_result"]["refused"] is True
    assert attaches(aws) == []
    # The platform wrote nothing, so cleanup removes the marker and leaves that AWSDenyAll to its owner.
    assert cleanup(env, run).status_code == 200
    assert detaches(aws) == [] and aws.quarantined() and c.MARKER_POLICY_NAME not in aws.state.inline
    state = cleanup_state(env, run)
    assert state["independent_quarantine"] is True and state["ownership"]["verdict"] == "none"


def test_a_role_off_the_baseline_is_refused_before_anything_changes(env, aws):
    run, _ = completed_run(env)
    aws.state.attached.append(("ReadOnlyAccess", "arn:aws:iam::aws:policy/ReadOnlyAccess"))
    response = request(env, incident_of(env, run))
    assert response.status_code == 409 and response.json()["error"] == "lab_role_not_as_expected"
    assert writes(aws) == []


def test_nothing_is_attached_when_the_pre_state_cannot_be_captured(env, aws, monkeypatch):
    run, incident, row = requested(env)

    def broken(self, *args):
        raise AwsError("Throttling")
    monkeypatch.setattr(AwsIamQuarantineAdapter, "capture_state", broken)
    body = approve(env, row["id"]).json()
    assert body["status"] == "failed" and body["verification_result"]["stage"] == "capture_state"
    assert body["pre_state"]["captured"] is False and attaches(aws) == []


# --- 3. explicit, separate approval --------------------------------------------------------
@pytest.mark.parametrize("approver, role, why", [
    ("operator-carol", "approver", "requested this response"),
    ("operator-bob", "approver", "started the run"),
    ("admin-alice", "admin", "granted the experiment authorization"),
])
def test_the_approver_is_nobody_who_requested_ran_or_authorized_it(env, aws, approver, role, why):
    _, _, row = requested(env)
    response = approve(env, row["id"], user=approver, role=role)
    assert response.status_code == 403 and response.json()["error"] == "separation_of_duties"
    assert why in response.json()["detail"]
    assert writes(aws) == []


def test_an_admin_cannot_override_separation_for_the_quarantine(env, aws):
    run, _ = completed_run(env)
    incident = incident_of(env, run)
    row = request(env, incident, user="admin-zed", role="admin").json()
    response = approve(env, row["id"], user="admin-zed", role="admin")
    assert response.status_code == 403 and "no override" in response.json()["detail"]
    assert writes(aws) == []


def test_approval_needs_a_reason_and_an_approver_role(env, aws):
    _, _, row = requested(env)
    assert approve(env, row["id"], body={}).status_code == 422
    assert approve(env, row["id"], body={"reason": "  "}).json()["error"] == "reason_required"
    assert approve(env, row["id"], user="operator-erin", role="operator").status_code == 403
    assert writes(aws) == []


def test_a_plan_approval_never_approves_the_quarantine(env, aws):
    run, _ = completed_run(env)
    incident = incident_of(env, run)
    as_user(env["app"], "operator", "operator-carol")
    (rec,) = [r for r in env["client"].post(f"{API}/incidents/{incident['id']}/recommendations").json()
              if r["action"] == "quarantine_iam_role"]
    plan = env["client"].post(f"{API}/incidents/{incident['id']}/plans",
                              json={"recommendation_ids": [rec["id"]]}).json()
    assert env["client"].post(f"{API}/plans/{plan['id']}/submit").status_code == 200
    as_user(env["app"], "approver", "approver-dave")
    approved = env["client"].post(f"{API}/plans/{plan['id']}/approve", json=REASON).json()
    (action,) = approved["actions"]
    assert action["status"] == "pending_approval" and writes(aws) == []
    # ... it is approved on its own
    assert approve(env, action["id"]).json()["status"] == "verified"


def test_an_expired_authorization_stops_execution_but_not_cleanup(env, aws):
    run, incident, row = requested(env)
    with Session(env["engine"]) as session:
        for auth in session.scalars(select(CloudExperimentAuthorization)):
            auth.expires_at = auth.expires_at - timedelta(days=1)
        session.commit()
    response = approve(env, row["id"])
    assert response.status_code == 409 and response.json()["error"] == "not_authorized"
    assert writes(aws) == []
    assert cleanup(env, run).status_code == 200 and aws.at_baseline()


def test_a_response_for_an_earlier_run_cannot_act_on_a_later_run(env, aws):
    authorization = grant(env, max_runs=3)
    run, _ = completed_run(env, authorization)
    row = request(env, incident_of(env, run)).json()
    assert cleanup(env, run).status_code == 200
    second, _ = completed_run(env, authorization)
    response = approve(env, row["id"])
    assert response.status_code == 409 and response.json()["error"] == "run_superseded"
    assert writes(aws) == []


def test_another_account_reported_by_sts_refuses_execution(env, aws):
    from app.cloud_lab.aws import CallerIdentity

    _, _, row = requested(env)
    aws.identity_value = CallerIdentity("210987654321", "us-east-1", "cal-d4-monitor")
    response = approve(env, row["id"])
    assert response.status_code == 409 and response.json()["error"] == "aws_identity"
    assert writes(aws) == []


# --- 4. verification through the monitor role and the lab role's permissions ------------------
def test_attach_propagation_delay_is_waited_out(env, aws):
    aws.state.attach_lag = 3
    _, _, row = requested(env)
    body = approve(env, row["id"]).json()
    assert body["status"] == "verified", body["verification_result"]


def test_probes_still_allowed_after_the_attach_fail_the_response(env, aws):
    _, incident, row = requested(env)
    score, _ = risk_factor(env, incident["id"])
    aws.p2_forced_allow = True  # the lab role can still use the marker's permission
    body = approve(env, row["id"]).json()
    assert body["status"] == "failed"
    assert body["verification_result"]["probes"]["observed"]["P2"] == "allow"
    assert aws.quarantined()  # never detached on a failed verification: cleanup decides
    assert risk_factor(env, incident["id"])[0] == score  # a failed response never lowers the risk


def test_monitor_reads_failing_make_the_response_inconclusive(env, aws, monkeypatch):
    _, incident, row = requested(env)
    score, _ = risk_factor(env, incident["id"])
    original = AwsIamQuarantineAdapter.execute

    def execute_then_break_reads(self, *args):
        sent = original(self, *args)
        aws.state.fail_list_attached = 100
        return sent
    monkeypatch.setattr(AwsIamQuarantineAdapter, "execute", execute_then_break_reads)
    body = approve(env, row["id"]).json()
    assert body["status"] == "inconclusive" and body["verification_result"]["monitor_read"]["attached"] is False
    assert risk_factor(env, incident["id"])[0] == score


def test_an_attach_error_with_a_request_id_is_matched_and_cleanup_restores_the_baseline(env, aws):
    run, _, row = requested(env)
    aws.state.attach_mode = "error_before"   # AWS answered (with a request id): not applied
    body = approve(env, row["id"]).json()
    assert body["status"] == "failed" and "whether it was applied is unknown" in body["verification_result"]["error"]
    assert not aws.quarantined()
    aws.state.attach_mode = None
    assert cleanup(env, run).status_code == 200
    assert aws.at_baseline() and cleanup_state(env, run)["ownership"]["verdict"] == "owned"
    baseline_untouched(aws)


def test_an_attach_that_timed_out_has_unknown_ownership_and_is_never_detached(env, aws):
    """No answer, so no request id: the AWSDenyAll there cannot be shown to be the platform's
    (even though the platform probably attached it). Cleanup keeps it; a person decides."""
    run, _, row = requested(env)
    aws.state.attach_mode = "error_after"
    body = approve(env, row["id"]).json()
    assert body["status"] == "failed" and aws.quarantined()
    aws.state.attach_mode = None
    response = cleanup(env, run)
    assert response.status_code == 502 and "ownership_ambiguous" in response.json()["detail"]
    assert detaches(aws) == [] and aws.quarantined() and c.MARKER_POLICY_NAME not in aws.state.inline
    state = cleanup_state(env, run)
    assert (state["cause"], state["requires_manual"]) == ("ownership_ambiguous", True)
    assert state["ownership"]["unidentified"] and any("CloudTrail" in step for step in state["recovery"])
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"


# --- 5. rollback from the captured pre-response state ------------------------------------------
def test_rollback_removes_the_marker_first_then_detaches_its_own_awsdenyall_and_verifies(env, aws):
    run, incident, body = contained(env)
    aws.state.writes.clear()
    response = rollback(env, body["id"])
    assert response.status_code == 200, response.text
    rolled = response.json()
    assert rolled["status"] == "rolled_back"
    # Order: the marker is deleted and proven gone before AWSDenyAll is detached.
    assert [name for name, _ in aws.mutations()] == ["delete_role_policy", "detach_role_policy"]
    assert detaches(aws) == [{"PolicyArn": p.QUARANTINE_ARN}] and not aws.quarantined()
    assert c.MARKER_POLICY_NAME not in aws.state.inline and aws.at_baseline()
    check = rolled["rollback_result"]["check"]
    assert check["passed"] is True and check["probes"]["observed"] == BASELINE   # P2 (the marker's) denied
    assert rolled["rollback_result"]["sent"]["ownership"]["verdict"] == "owned"
    baseline_untouched(aws)
    _, explanation = risk_factor(env, incident["id"])
    assert "quarantine_iam_role" in explanation and "no longer lowers the score" in explanation
    nothing_identifying(json.dumps(rolled))


def test_rollback_never_detaches_a_pre_existing_awsdenyall(env, aws):
    _, _, body = contained(env)
    set_response(env, body["id"], pre_state={**body["pre_state"], "quarantine_attached": True,
                                              "attached": [c.BASELINE_POLICY_NAME, c.QUARANTINE_POLICY_NAME]})
    rolled = rollback(env, body["id"]).json()
    assert detaches(aws) == [] and aws.quarantined()
    assert c.MARKER_POLICY_NAME not in aws.state.inline   # the marker is never given back
    assert rolled["status"] == "rolled_back"  # AWSDenyAll stays, as it was before the response


@pytest.mark.parametrize("pre_state", [None, {"captured": False, "error": "x"}, {"quarantine_attached": "yes"}])
def test_rollback_without_a_captured_pre_state_never_detaches(env, aws, pre_state):
    _, _, body = contained(env)
    set_response(env, body["id"], pre_state=pre_state)
    response = rollback(env, body["id"])
    # refused by the engine (no pre-state at all) or by the adapter (not a recorded bool)
    assert (response.status_code == 409 and response.json()["error"] == "rollback_state_unknown") or \
        response.json()["status"] == "rollback_failed", response.text
    assert detaches(aws) == [] and aws.quarantined()


def test_a_detach_error_fails_closed_and_reverifies_the_quarantine(env, aws):
    _, _, body = contained(env)
    aws.state.fail_detach = True
    rolled = rollback(env, body["id"]).json()
    assert rolled["status"] == "rollback_failed" and rolled["rollback_result"]["requires_manual"] is True
    assert rolled["rollback_result"]["cleanup_stage"] == "requarantined"
    assert aws.quarantined() and c.MARKER_POLICY_NAME not in aws.state.inline
    baseline_untouched(aws)


def test_rollback_that_cannot_be_verified_requarantines(env, aws):
    _, _, body = contained(env)
    aws.p2_allow_unless_quarantined = True  # after the detach, P2 still allowed: never the baseline
    rolled = rollback(env, body["id"]).json()
    assert rolled["status"] == "rollback_failed"
    assert rolled["rollback_result"]["cleanup_stage"] == "requarantined"
    assert aws.quarantined() and len(attaches(aws)) == 2


def test_rollback_that_cannot_requarantine_reports_uncertain(env, aws):
    _, _, body = contained(env)
    aws.p2_allow_unless_quarantined = True
    original_attach = aws.state.attach_role_policy

    def refuse(**kwargs):
        raise AwsError("Throttling")
    aws.state.attach_role_policy = refuse
    rolled = rollback(env, body["id"]).json()
    aws.state.attach_role_policy = original_attach
    assert rolled["status"] == "rollback_failed"
    assert rolled["rollback_result"]["cleanup_stage"] == "uncertain"
    assert rolled["rollback_result"]["requires_manual"] is True


def test_rollback_is_blocked_while_a_run_needs_manual_recovery(env, aws):
    run, _, body = contained(env)
    with Session(env["engine"]) as session:
        row = session.get(ScenarioRun, uuid.UUID(run["id"]))
        row.summary = {**(row.summary or {}), "cleanup": {"stage": "uncertain", "requires_manual": True}}
        session.commit()
    response = rollback(env, body["id"])
    assert response.status_code == 409 and response.json()["error"] == "recovery_required"
    assert detaches(aws) == [] and aws.quarantined()


# --- 6. cleanup and the recovery gates -----------------------------------------------------
def test_cleanup_after_the_quarantine_restores_the_baseline_and_reverts_the_response(env, aws):
    run, incident, body = contained(env)
    response = cleanup(env, run)
    assert response.status_code == 200, response.text
    assert aws.at_baseline()
    assert detaches(aws) == [{"PolicyArn": p.QUARANTINE_ARN}]  # after the marker was proven gone
    order = [name for name, _ in aws.mutations()]
    assert order.index("delete_role_policy") < order.index("detach_role_policy")
    baseline_untouched(aws)
    row = env["client"].get(f"{API}/responses/{body['id']}").json()
    assert row["status"] == "reverted" and row["rollback_result"]["verified"] is True
    assert row["rollback_result"]["check"]["stage"] == "restored"
    _, explanation = risk_factor(env, incident["id"])
    assert "reverted by cleanup:manual" in explanation
    (audit,) = audit_rows(env, "cleanup")
    assert audit.detail["responses_reverted"] == [body["id"]]
    assert audit.detail["cloud"]["reset_iam_lab_role"]["quarantine_preexisting"] is False
    timeline = env["client"].get(f"{API}/incidents/{incident['id']}").json()["timeline"]
    assert any("Lab role: restored; AWSDenyAll not attached; baseline verified." in e["description"]
               for e in timeline)


@pytest.mark.parametrize("status", ["verified", "inconclusive", "executed", "rollback_failed"])
def test_a_quarantine_in_effect_blocks_new_runs(env, aws, status):
    run, _, body = contained(env)
    set_response(env, body["id"], status=status)
    response = start(env, env["authorization"])
    assert response.status_code == 409 and response.json()["error"] == "recovery_required"
    assert "quarantine_iam_role" in response.json()["detail"]


def test_new_runs_are_allowed_again_after_a_verified_rollback_and_cleanup(env, aws):
    authorization = None
    run, _, body = contained(env)
    assert rollback(env, body["id"]).json()["status"] == "rolled_back"
    assert cleanup(env, run).status_code == 200 and aws.at_baseline()
    with Session(env["engine"]) as session:
        authorization = session.scalars(select(CloudExperimentAuthorization)).one()
        auth = {"id": str(authorization.id), "scope_fingerprint": authorization.scope_fingerprint}
    response = start(env, auth)
    assert response.status_code == 201, response.text


def test_cleanup_waits_for_a_quarantine_being_executed(env, aws):
    run, _, row = requested(env)
    set_response(env, row["id"], status="approved")
    response = cleanup(env, run)
    assert response.status_code == 409 and response.json()["error"] == "response_in_progress"
    assert [n for n, _ in aws.mutations() if n != "put_role_policy"] == []


def test_a_failed_cleanup_after_the_quarantine_keeps_it_and_blocks_runs(env, aws):
    run, _, body = contained(env)
    aws.state.attached.append(("ReadOnlyAccess", "arn:aws:iam::aws:policy/ReadOnlyAccess"))
    response = cleanup(env, run)
    assert response.status_code == 502
    assert aws.quarantined() and detaches(aws) == []
    assert env["client"].get(f"{API}/responses/{body['id']}").json()["status"] == "verified"  # still in effect
    state = env["client"].get(f"{API}/runs/{run['id']}").json()["summary"]["cleanup"]
    assert state["stage"] == "baseline_mismatch" and state["requires_manual"] is True
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"


def test_cleanup_after_a_quarantine_without_a_captured_pre_state_never_lifts_it(env, aws):
    run, _, body = contained(env)
    set_response(env, body["id"], pre_state={"captured": False, "error": "x"})
    response = cleanup(env, run)
    assert response.status_code == 502
    assert aws.quarantined() and detaches(aws) == []
    state = env["client"].get(f"{API}/runs/{run['id']}").json()["summary"]["cleanup"]
    assert state["stage"] == "pre_state_unknown" and state["requires_manual"] is True


def test_uncertain_cleanup_after_the_quarantine_still_blocks_runs_and_rollback(env, aws):
    run, _, body = contained(env)
    aws.p2_forced_allow = True  # after the detach the probes show an unexpected permission...
    original_attach = aws.state.attach_role_policy

    def refuse(**kwargs):  # ... and the compensating attach fails
        raise AwsError("Throttling")
    aws.state.attach_role_policy = refuse
    response = cleanup(env, run)
    aws.state.attach_role_policy = original_attach
    assert response.status_code == 502
    state = env["client"].get(f"{API}/runs/{run['id']}").json()["summary"]["cleanup"]
    assert state["stage"] == "uncertain" and state["requires_manual"] is True
    assert start(env, env["authorization"]).json()["error"] == "recovery_required"
    assert rollback(env, body["id"]).json()["error"] == "recovery_required"


# --- 7. risk: D4 uses the existing factors; D1/D2 unchanged -----------------------------------
def test_risk_history_records_each_response_outcome(env, aws):
    run, incident, body = contained(env)
    assert rollback(env, body["id"]).json()["status"] == "rolled_back"
    history = env["client"].get(f"{API}/incidents/{incident['id']}/risk").json()["history"]
    triggers = [h["trigger"] for h in history]
    assert triggers[0] == "new_alert" and "response_verified" in triggers and triggers[-1] == "response_rolled_back"
    nothing_identifying(json.dumps(history))


# --- 8. audit evidence ----------------------------------------------------------------------
def test_every_step_is_audited_without_account_ids_or_arns(env, aws):
    run, incident, body = contained(env)
    assert rollback(env, body["id"]).json()["status"] == "rolled_back"
    assert cleanup(env, run).status_code == 200
    actions = [row.action for row in audit_rows(env) if row.object_type == "response_action"]
    for expected in ("response.requested", "response.approved", "response.executed", "response.verified",
                     "response.rollback_requested", "response.rolled_back"):
        assert expected in actions, actions
    (approved,) = audit_rows(env, "response.approved")
    assert approved.detail["separation"] == {"requested_by": "operator-carol", "run_started_by": "operator-bob",
                                             "authorization_granted_by": "admin-alice"}
    assert approved.detail["reason"] == REASON["reason"] and approved.actor == "approver-dave"
    for row in audit_rows(env):
        nothing_identifying(json.dumps(row.detail or {}))
    full = env["client"].get(f"{API}/responses/{body['id']}").json()
    nothing_identifying(json.dumps(full))
    assert [a["kind"] for a in full["attempts"]] == ["execute", "verify", "rollback", "verify_rollback"]


# --- 9. ownership of AWSDenyAll (review: the attach race) -------------------------------------
def _foreign_attach_just_before_ours(aws):
    """Someone else attaches AWSDenyAll after execute's read and before its AttachRolePolicy,
    which then succeeds anyway (IAM's attach is idempotent)."""
    original = aws.state.attach_role_policy

    def racing(**kwargs):
        aws.state.attach_role_policy = original
        aws.quarantine_now("other-operator")
        return original(**kwargs)
    aws.state.attach_role_policy = racing


def test_a_foreign_attach_racing_ours_makes_ownership_ambiguous_and_nothing_is_detached(env, aws):
    run, incident, row = requested(env)
    _foreign_attach_just_before_ours(aws)
    body = approve(env, row["id"]).json()
    # Our call succeeded and the role is contained, but that success proves nothing about ownership.
    assert body["status"] == "verified" and aws.quarantined()
    aws.state.writes.clear()
    refused = rollback(env, body["id"])
    # Ownership is not established: the rollback is refused before anything changes, the marker
    # included (audit L3); the response stays as it was.
    assert refused.status_code == 409 and refused.json()["error"] == "ownership_not_established"
    assert "someone other than the platform" in refused.json()["detail"]
    assert aws.mutations() == [] and aws.quarantined() and c.MARKER_POLICY_NAME in aws.state.inline
    assert response_status(env, body["id"]) == "verified"
    # Cleanup reaches the same verdict: it removes the marker, keeps AWSDenyAll, and a person decides.
    response = cleanup(env, run)
    assert response.status_code == 502 and "ownership_ambiguous" in response.json()["detail"]
    assert c.MARKER_POLICY_NAME not in aws.state.inline
    result = cleanup_state(env, run)
    (foreign,) = result["ownership"]["foreign"]
    assert (foreign["event"], foreign["principal"]) == ("AttachRolePolicy", "cal-d4-other-operator")
    assert any("CloudTrail" in step for step in result["recovery"])
    assert detaches(aws) == [] and aws.quarantined()
    assert cleanup_state(env, run)["requires_manual"] is True
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"
    nothing_identifying(json.dumps(refused.json()) + json.dumps(result))


def test_every_platform_awsdenyall_write_is_recorded_with_its_aws_request_id(env, aws):
    run, _, body = contained(env)
    assert rollback(env, body["id"]).json()["status"] == "rolled_back"
    rows = audit_rows(env, "aws.quarantine_write")
    intents = [r.detail for r in rows if r.detail["phase"] == "intent"]
    done = [r.detail for r in rows if r.detail["phase"] == "done"]
    assert [(d["op"], d["by"].split(":")[0]) for d in intents] == [("attach", "response"), ("detach", "response")]
    assert all(d["outcome"] == "ok" and d["request_id"] for d in done)
    trail = {e["requestID"] for e in aws.trail_events() if e["eventName"] in ("AttachRolePolicy", "DetachRolePolicy")}
    assert {d["request_id"] for d in done} == trail     # each matched in CloudTrail
    assert all(r.object_id == run["id"] for r in rows)
    for row in rows:
        nothing_identifying(json.dumps(row.detail))


def test_ownership_not_yet_settled_refuses_rollback_without_any_change(env, aws):
    run, _, body = contained(env)
    env["settings"] = env["settings"].__class__(**{**env["settings"].__dict__,
                                                  "aws_lab": aws_settings(ownership_settle_seconds=900)})
    aws.state.writes.clear()
    response = rollback(env, body["id"])
    assert response.status_code == 409 and response.json()["error"] == "ownership_pending"
    assert aws.mutations() == [] and aws.quarantined() and c.MARKER_POLICY_NAME in aws.state.inline
    assert env["client"].get(f"{API}/responses/{body['id']}").json()["status"] == "verified"
    # Cleanup removes the marker, keeps AWSDenyAll, and says to retry later (not manual).
    response = cleanup(env, run)
    assert response.status_code == 502 and "ownership_pending" in response.json()["detail"]
    assert detaches(aws) == [] and aws.quarantined() and c.MARKER_POLICY_NAME not in aws.state.inline
    state = cleanup_state(env, run)
    assert (state["cause"], state["requires_manual"]) == ("ownership_pending", False)
    assert state["ownership"]["retry_after"]
    # Settled: the retry establishes ownership and lifts the platform's own AWSDenyAll.
    env["settings"] = env["settings"].__class__(**{**env["settings"].__dict__, "aws_lab": aws_settings()})
    assert cleanup(env, run).status_code == 200 and aws.at_baseline()


# --- 10. rollback never restores the marker's permission --------------------------------------
def test_rollback_never_restores_marker_permissions(env, aws):
    _, _, body = contained(env)
    assert body["pre_state"]["probes"] == MARKER      # what was captured includes the marker's P2
    rolled = rollback(env, body["id"]).json()
    assert rolled["status"] == "rolled_back"
    assert c.MARKER_POLICY_NAME not in aws.state.inline
    assert aws.probe_results() == BASELINE           # P2 denied: the marker's permission is gone
    assert rolled["rollback_result"]["check"]["expected"]["inline"] == []


def test_a_marker_that_cannot_be_removed_keeps_the_quarantine_and_needs_a_person(env, aws):
    run, _, body = contained(env)
    aws.state.fail_delete = True
    aws.state.writes.clear()
    rolled = rollback(env, body["id"]).json()
    assert rolled["status"] == "rollback_failed"
    result = rolled["rollback_result"]
    assert (result["cleanup_stage"], result["requires_manual"]) == ("marker_not_removed", True)
    assert detaches(aws) == [] and aws.quarantined()  # never detached while the marker may be there
    assert aws.probe_results() == DENIED
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"
    baseline_untouched(aws)


def test_a_baseline_off_its_document_stops_the_rollback_before_the_detach(env, aws):
    _, _, body = contained(env)
    aws.state.managed[p.baseline_arn(ACCOUNT)] = {"Version": "2012-10-17", "Statement": []}
    rolled = rollback(env, body["id"]).json()
    assert rolled["status"] == "rollback_failed"
    assert rolled["rollback_result"]["cleanup_stage"] == "baseline_mismatch"
    assert detaches(aws) == [] and aws.quarantined() and c.MARKER_POLICY_NAME not in aws.state.inline


# --- 11. re-verification: the current state, not the historical one ---------------------------
def reverify(env, response_id, user="operator-carol", role="operator"):
    as_user(env["app"], role, user)
    return env["client"].post(f"{API}/responses/{response_id}/reverify")


def test_reverify_confirms_the_quarantine_as_it_is_now(env, aws):
    _, _, body = contained(env)
    aws.state.writes.clear()
    response = reverify(env, body["id"])
    assert response.status_code == 200, response.text
    again = response.json()
    assert again["status"] == "verified" and aws.mutations() == []      # read-only
    result = again["verification_result"]
    assert result["observed"]["awsdenyall_attached"] is True and result["checked_at"] > body["verification_result"]["checked_at"]
    checks = [a for a in again["attempts"] if a["kind"] == "verify"]
    assert len(checks) == 2                                              # the earlier check is kept
    nothing_identifying(json.dumps(again))


def test_reverify_finds_a_quarantine_removed_outside_the_platform_and_raises_the_risk(env, aws):
    _, incident, body = contained(env)
    lowered, _ = risk_factor(env, incident["id"])
    aws.lift_now("other-operator")                     # stale: verified, but no longer true
    again = reverify(env, body["id"]).json()
    assert again["status"] == "failed"
    assert again["verification_result"]["observed"]["awsdenyall_attached"] is False
    score, explanation = risk_factor(env, incident["id"])
    assert score > lowered
    history = env["client"].get(f"{API}/incidents/{incident['id']}/risk").json()["history"]
    assert history[-1]["trigger"] == "response_reverified"


def test_reverify_with_aws_errors_is_inconclusive_and_changes_nothing(env, aws, monkeypatch):
    _, _, body = contained(env)
    from app.cloud_lab import iam_lab

    def broken(*args, **kwargs):
        raise AwsError("Throttling")
    monkeypatch.setattr(iam_lab, "inspect_role", broken)
    aws.state.writes.clear()
    again = reverify(env, body["id"]).json()
    assert again["status"] == "inconclusive" and aws.mutations() == []
    assert "Throttling" in json.dumps(again["verification_result"])
    monkeypatch.undo()
    assert reverify(env, body["id"]).json()["status"] == "verified"


def test_reverify_works_after_the_authorization_expired_but_not_in_another_account(env, aws):
    _, _, body = contained(env)
    with Session(env["engine"]) as session:
        for row in session.scalars(select(CloudExperimentAuthorization)):
            row.expires_at = row.created_at
        session.commit()
    assert reverify(env, body["id"]).json()["status"] == "verified"    # read-only: no authorization needed
    from app.cloud_lab.aws import CallerIdentity
    aws.identity_value = CallerIdentity("210987654321", "us-east-1", "cal-d4-monitor")
    response = reverify(env, body["id"])
    assert response.status_code == 409 and response.json()["error"] == "aws_identity"


# --- 12. serialization and the decision lock --------------------------------------------------
def test_operations_on_the_lab_role_are_serialized(env, aws):
    from app.cloud_lab import ownership

    authorization = grant(env)
    with ownership.role_lock(env["lab_id"]):       # another operation holds the role
        response = start(env, authorization)
        assert response.status_code == 409 and response.json()["error"] == "lab_role_busy", response.text
    run, _ = completed_run(env, authorization)
    row = request(env, incident_of(env, run)).json()
    body = approve(env, row["id"]).json()
    assert body["status"] == "verified"
    with ownership.role_lock(env["lab_id"]):
        for response in (rollback(env, body["id"]), reverify(env, body["id"]), cleanup(env, run)):
            assert response.status_code == 409 and response.json()["error"] == "lab_role_busy", response.text
    assert aws.quarantined()
    assert env["client"].get(f"{API}/responses/{body['id']}").json()["status"] == "verified"


def test_the_engine_decision_lock_is_not_held_through_iam_polling(env, aws, monkeypatch):
    from app.response import engine as engine_module

    _, _, row = requested(env)
    held = []
    original = AwsIamQuarantineAdapter.verify

    def watching(self, *args):
        held.append(engine_module._decision_lock.locked())
        return original(self, *args)
    monkeypatch.setattr(AwsIamQuarantineAdapter, "verify", watching)
    assert approve(env, row["id"]).json()["status"] == "verified"
    assert held == [False]


def test_an_approved_quarantine_is_executed_exactly_once(env, aws):
    from app.response.engine import ResponseEngine

    _, _, row = requested(env)
    body = approve(env, row["id"]).json()
    assert body["status"] == "verified" and len(attaches(aws)) == 1
    with Session(env["engine"]) as session:
        engine = ResponseEngine(session, None, {}, settings=env["settings"], aws_clients=lambda: aws,
                                aws_sleep=lambda s: None, actor="approver-dave")
        engine._execute_serialized(uuid.UUID(body["id"]))   # a duplicate (e.g. a retried background job)
    assert len(attaches(aws)) == 1


# --- 13. a quarantine the platform did not make, or refused to make ---------------------------
def test_a_refused_execution_leaves_an_independent_quarantine_alone(env, aws):
    run, _, row = requested(env)
    with Session(env["engine"]) as session:   # the authorization lapses between approval and execution
        for auth in session.scalars(select(CloudExperimentAuthorization)):
            auth.expires_at = auth.created_at
        session.commit()
    response = approve(env, row["id"])
    assert response.status_code == 409 and response.json()["error"] == "not_authorized"
    assert attaches(aws) == [] and audit_rows(env, "aws.quarantine_write") == []
    aws.quarantine_now("other-operator")       # its owner contains the role by hand
    assert cleanup(env, run).status_code == 200
    state = cleanup_state(env, run)
    assert state["independent_quarantine"] is True and aws.quarantined() and detaches(aws) == []
    assert c.MARKER_POLICY_NAME not in aws.state.inline
    assert any("but not by the platform" in step for step in state["recovery"])
    timeline = env["client"].get(f"{API}/incidents/{incident_of(env, run)['id']}").json()["timeline"]
    assert any("left in place for its owner" in json.dumps(e) for e in timeline)


# --- audit fixes (final D4 audit) ---------------------------------------------------------------
def run_summary(env, run):
    return env["client"].get(f"{API}/runs/{run['id']}").json()["summary"]


def _lose_the_ledger(env, response_id, outcome):
    """The crash window: AttachRolePolicy reached AWS, the backend stopped before its ledger rows
    were committed (they are lost), and start-up recovery marked the attempt (ownership.py, 1)."""
    from app.models import ResponseAttempt

    with Session(env["engine"]) as session:
        for row in session.scalars(select(AuditLog).where(AuditLog.action == "aws.quarantine_write")):
            session.delete(row)
        (attempt,) = [a for a in session.scalars(select(ResponseAttempt).where(
            ResponseAttempt.action_id == uuid.UUID(response_id))) if a.kind == "execute"]
        attempt.outcome = outcome
        attempt.result = None if outcome in (None, "interrupted") else attempt.result
        if outcome is None:
            attempt.finished_at = None
        session.commit()


# M2 ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("outcome", ["interrupted", None, "succeeded"])
def test_a_quarantine_whose_ledger_was_lost_is_ambiguous_never_someone_elses(env, aws, outcome):
    run, _, body = contained(env)
    _lose_the_ledger(env, body["id"], outcome)
    assert audit_rows(env, "aws.quarantine_write") == []
    aws.state.writes.clear()
    response = cleanup(env, run)
    assert response.status_code == 502 and "ownership_ambiguous" in response.json()["detail"]
    state = cleanup_state(env, run)
    assert (state["cause"], state["requires_manual"]) == ("ownership_ambiguous", True)
    assert state["independent_quarantine"] is False and state["ownership"]["verdict"] == "ambiguous"
    assert "may have reached AWS" in state["ownership"]["basis"]
    # AWSDenyAll is kept and never labelled someone else's; the marker is removed.
    assert detaches(aws) == [] and aws.quarantined() and c.MARKER_POLICY_NAME not in aws.state.inline
    assert not any("but not by the platform" in step for step in state["recovery"])
    # The recovery gate stays: no new run, and another cleanup reaches the same verdict.
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"
    assert cleanup(env, run).status_code == 502 and cleanup_state(env, run)["requires_manual"] is True
    nothing_identifying(json.dumps(state))


def test_a_refused_execution_is_recorded_as_refused_and_changes_nothing_of_ownership(env, aws, monkeypatch):
    """A refusal made before the call (AWSDenyAll attached by someone else in the meantime) is
    not the crash window: any AWSDenyAll stays someone else's (`none`)."""
    from app.models import ResponseAttempt

    run, _, row = requested(env)
    original = AwsIamQuarantineAdapter.execute

    def someone_else_first(self, spec, parameters, ctx):
        aws.quarantine_now("other-operator")
        return original(self, spec, parameters, ctx)
    monkeypatch.setattr(AwsIamQuarantineAdapter, "execute", someone_else_first)
    approve(env, row["id"])
    with Session(env["engine"]) as session:
        (attempt,) = [a for a in session.scalars(select(ResponseAttempt).where(
            ResponseAttempt.action_id == uuid.UUID(row["id"]))) if a.kind == "execute"]
        assert attempt.outcome == "failed" and attempt.result == {"stage": "execute", "refused": True}
    assert attaches(aws) == []
    assert cleanup(env, run).status_code == 200
    state = cleanup_state(env, run)
    assert state["independent_quarantine"] is True and aws.quarantined() and detaches(aws) == []


def test_which_execute_attempts_may_have_reached_aws():
    from app.cloud_lab.recovery import _may_have_written
    from app.models import ResponseAttempt

    def attempt(kind="execute", outcome=None, result=None):
        return ResponseAttempt(kind=kind, outcome=outcome, result=result, actor="x")
    assert _may_have_written(attempt())                                   # never finished (crash)
    assert _may_have_written(attempt(outcome="interrupted"))
    assert _may_have_written(attempt(outcome="succeeded"))
    assert _may_have_written(attempt(outcome="failed", result={"stage": "execute"}))   # an AWS error
    assert not _may_have_written(attempt(outcome="failed", result={"stage": "execute", "refused": True}))
    assert not _may_have_written(attempt(kind="verify", outcome="interrupted"))


# M3 ------------------------------------------------------------------------------------------------
def _hide_next_foreign_attach(aws):
    """Someone else attaches AWSDenyAll (an IAM no-op: it is already attached), but its event is
    not yet in Event history (CloudTrail can lag ~15 minutes). Returns a function revealing it."""
    aws.quarantine_now("other-operator")
    hidden = aws.trail.pop()

    def reveal():
        aws.trail.append(hidden)
    return reveal


def test_a_lift_on_owned_schedules_a_recheck_that_blocks_new_runs_until_confirmed(env, aws):
    run, _, _ = contained(env)
    assert cleanup(env, run).status_code == 200 and aws.at_baseline()
    recheck = run_summary(env, run)["ownership_recheck"]
    assert recheck["status"] == "due" and recheck["by"] == "cleanup"
    assert cleanup_state(env, run)["ownership_recheck_after"] == recheck["after"]
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"
    assert "re-checked in CloudTrail" in blocked.json()["detail"]
    aws.state.writes.clear()
    assert cleanup(env, run).status_code == 200
    assert run_summary(env, run)["ownership_recheck"]["status"] == "confirmed"
    assert aws.mutations() == [] and aws.at_baseline()
    assert start(env, env["authorization"]).status_code == 201


def test_a_foreign_attach_hidden_at_the_decision_is_caught_by_the_recheck_and_requarantined(env, aws):
    run, _, _ = contained(env)
    reveal = _hide_next_foreign_attach(aws)
    # The decision cannot see it: `owned`, and the platform lifts AWSDenyAll.
    assert cleanup(env, run).status_code == 200 and not aws.quarantined()
    reveal()   # CloudTrail catches up
    aws.state.writes.clear()
    response = cleanup(env, run)
    assert response.status_code == 502
    summary = run_summary(env, run)
    assert summary["ownership_recheck"]["status"] == "failed"
    (foreign,) = summary["ownership_recheck"]["foreign"]
    assert (foreign["event"], foreign["principal"]) == ("AttachRolePolicy", "cal-d4-other-operator")
    state = summary["cleanup"]
    assert (state["stage"], state["cause"], state["requires_manual"]) == \
        ("requarantined", "ownership_recheck_failed", True)
    # The quarantine is put back (and verified), and only that: a person decides.
    assert [name for name, _ in aws.mutations()] == ["attach_role_policy"] and aws.quarantined()
    assert aws.probe_results() == DENIED
    assert any("not the platform's" in step for step in state["recovery"])
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"
    # The re-attach is the platform's own write, recorded like every other.
    assert [r.detail["by"] for r in audit_rows(env, "aws.quarantine_write") if r.detail["phase"] == "intent"][-1] \
        == "recheck"
    # The owner decides it is not needed and detaches it by hand; a cleanup then verifies the
    # baseline (it never lifts on the ambiguous verdict) and the run stops blocking the lab.
    aws.lift_now("other-operator")
    aws.state.writes.clear()
    assert cleanup(env, run).status_code == 200
    assert aws.mutations() == [] and aws.at_baseline()
    assert run_summary(env, run)["ownership_recheck"]["status"] == "resolved"
    assert start(env, env["authorization"]).status_code == 201
    nothing_identifying(json.dumps(summary))


def test_a_recheck_is_never_early_and_a_pending_one_changes_nothing(env, aws):
    run, _, _ = contained(env)
    assert cleanup(env, run).status_code == 200
    with Session(env["engine"]) as session:   # the re-check is due in the future
        row = session.get(ScenarioRun, uuid.UUID(run["id"]))
        recheck = dict(row.summary["ownership_recheck"])
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        row.summary = {**row.summary, "ownership_recheck": {**recheck, "after": future}}
        session.commit()
    lookups = aws.lookups
    aws.state.writes.clear()
    early = cleanup(env, run)
    assert early.status_code == 409 and early.json()["error"] == "ownership_recheck_pending"
    assert aws.lookups == lookups and aws.mutations() == []      # no AWS call at all
    # Due by the clock, but CloudTrail is not yet trusted to be complete: still pending, nothing changed.
    with Session(env["engine"]) as session:
        row = session.get(ScenarioRun, uuid.UUID(run["id"]))
        row.summary = {**row.summary, "ownership_recheck": recheck}
        session.commit()
    env["settings"] = env["settings"].__class__(**{**env["settings"].__dict__,
                                                  "aws_lab": aws_settings(ownership_settle_seconds=900)})
    pending = cleanup(env, run)
    assert pending.status_code == 502 and "not possible yet" in pending.json()["detail"]
    assert aws.mutations() == [] and run_summary(env, run)["ownership_recheck"]["status"] == "due"
    # A CloudTrail that cannot be read is pending too, never a confirmation.
    env["settings"] = env["settings"].__class__(**{**env["settings"].__dict__, "aws_lab": aws_settings()})
    aws.cloudtrail_region = "eu-west-1"    # the lookup refuses a client for another region
    assert cleanup(env, run).status_code == 502
    assert aws.mutations() == [] and run_summary(env, run)["ownership_recheck"]["status"] == "due"


def test_a_rollback_that_lifts_also_needs_the_recheck(env, aws):
    run, _, body = contained(env)
    rolled = rollback(env, body["id"]).json()
    assert rolled["status"] == "rolled_back" and rolled["rollback_result"]["sent"]["lifted"] is True
    recheck = run_summary(env, run)["ownership_recheck"]
    assert recheck["status"] == "due" and recheck["by"].endswith(":rollback")
    blocked = start(env, env["authorization"])
    assert blocked.status_code == 409 and blocked.json()["error"] == "recovery_required"
    assert cleanup(env, run).status_code == 200
    assert run_summary(env, run)["ownership_recheck"]["status"] == "confirmed"
    assert start(env, env["authorization"]).status_code == 201


def test_a_cleanup_that_lifts_nothing_needs_no_recheck(env, aws):
    run, _ = completed_run(env)          # no response: nothing to lift
    assert cleanup(env, run).status_code == 200 and aws.at_baseline()
    assert "ownership_recheck" not in run_summary(env, run)


# L2 ------------------------------------------------------------------------------------------------
def test_an_older_runs_cleanup_never_acts_on_a_later_runs_role_state(env, aws):
    first, authorization = completed_run(env)
    assert cleanup(env, first).status_code == 200
    second = wait(env, start(env, authorization).json()["id"])
    assert second["status"] == "completed" and c.MARKER_POLICY_NAME in aws.state.inline
    aws.state.writes.clear()
    response = cleanup(env, first)
    assert response.status_code == 409 and response.json()["error"] == "run_superseded"
    assert second["id"] in response.json()["detail"]
    assert aws.mutations() == [] and c.MARKER_POLICY_NAME in aws.state.inline   # the later run's marker stays
    assert cleanup(env, second).status_code == 200 and aws.at_baseline()


# L3 ------------------------------------------------------------------------------------------------
def test_rollback_decides_ownership_once_and_a_later_cloudtrail_error_changes_nothing(env, aws, monkeypatch):
    """The decision is taken once, before anything changes, and the rollback acts on that same
    decision: a CloudTrail error after it can neither stop the rollback half-way nor flip it."""
    from app.cloud_lab import recovery

    _, _, body = contained(env)
    decisions = []
    original = recovery.cleanup_decision

    def once_then_broken(*args, **kwargs):
        decisions.append(1)
        if len(decisions) > 1:
            raise AssertionError("ownership decided a second time")
        result = original(*args, **kwargs)
        aws.cloudtrail_region = "eu-west-1"   # CloudTrail unreadable from now on
        return result
    monkeypatch.setattr(recovery, "cleanup_decision", once_then_broken)
    rolled = rollback(env, body["id"]).json()
    assert rolled["status"] == "rolled_back" and len(decisions) == 1
    assert aws.at_baseline()


@pytest.mark.parametrize("trail", ["unreadable", "foreign"])
def test_rollback_refused_on_an_undecided_ownership_never_deletes_the_marker(env, aws, trail):
    _, _, body = contained(env)
    if trail == "unreadable":
        aws.cloudtrail_region = "eu-west-1"
        error = "ownership_pending"
    else:
        aws.quarantine_now("other-operator")
        error = "ownership_not_established"
    aws.state.writes.clear()
    response = rollback(env, body["id"])
    assert response.status_code == 409 and response.json()["error"] == error
    assert aws.mutations() == [] and c.MARKER_POLICY_NAME in aws.state.inline and aws.quarantined()
    assert response_status(env, body["id"]) == "verified"


def test_the_adapter_uses_the_decision_check_rollback_took(monkeypatch):
    from app.cloud_lab import experiment
    from app.response.adapters import ActionContext
    from app.response.aws_adapter import AwsActionContext

    calls = []
    owned = {"preexisting": False, "keep": False, "cause": None, "basis": "owned", "ownership": {"verdict": "owned"}}
    pending = {"preexisting": None, "keep": False, "cause": "ownership_pending", "basis": "later",
               "ownership": {"verdict": "pending", "reason": "later"}}
    answers = iter([owned, pending])
    aws_ctx = AwsActionContext(clients=None, account=ACCOUNT, authorization_id="a", sleep=lambda s: None,
                               ownership=lambda: calls.append(1) or next(answers))
    ctx = ActionContext(lab_id="l", lab_name=c.LAB_NAME, target_name=c.LAB_TARGET, registered=False, aws=aws_ctx)
    seen = {}

    def reset(clients, account, **kwargs):
        seen.update(kwargs)
        return {"ok": True, "stage": "restored", "cause": None, "requires_manual": False, "quarantined": False,
                "baseline_ok": True, "steps": [], "probes": None, "lifted": True}
    monkeypatch.setattr(experiment, "reset_lab_role", reset)
    adapter, spec = AwsIamQuarantineAdapter(), get_spec("quarantine_iam_role")
    adapter.check_rollback(spec, {}, {"quarantine_attached": False}, ctx)
    sent = adapter.rollback(spec, {}, {"quarantine_attached": False}, ctx)
    assert calls == [1] and seen["quarantine_preexisting"] is False and seen["keep_quarantine"] is False
    assert sent["lifted"] is True


# L5 ------------------------------------------------------------------------------------------------
def test_a_second_run_within_the_window_margin_sees_the_first_runs_writes_as_ambiguous(env, aws):
    """Documented limitation (ownership.py, WINDOW_MARGIN_SECONDS): a run started within a minute
    of the previous run's lift finds that lift in its window. Safe: nothing is detached."""
    first, _, _ = contained(env)
    assert cleanup(env, first).status_code == 200      # lifts on `owned`
    assert cleanup(env, first).status_code == 200      # the re-check confirms
    second = wait(env, start(env, env["authorization"]).json()["id"])
    assert second["status"] == "completed", second["error"]
    response = request(env, incident_of(env, second))
    assert approve(env, response.json()["id"]).json()["status"] == "verified"
    aws.state.writes.clear()
    result = cleanup(env, second)
    assert result.status_code == 502 and "ownership_ambiguous" in result.json()["detail"]
    state = cleanup_state(env, second)
    assert {e["event"] for e in state["ownership"]["foreign"]} == {"AttachRolePolicy", "DetachRolePolicy"}
    assert detaches(aws) == [] and aws.quarantined()
