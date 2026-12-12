"""tools/run_local_demo.py, registered-target mode (M3): its pre-flight and safety checks.

The checks read the platform's own API output, so they are tested against that output: the
registered-target harness of test_external_runs.py (the real ShopCloud app in-process, the real
backend API) produces the target, authorization and response documents the tool sees.
"""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_evidence  # noqa: E402
import run_local_demo as demo  # noqa: E402

from test_external_runs import (  # noqa: E402,F401  (fixtures are used by name)
    API, KEY, TOKEN, URL, _clear_active_labs, api, db, file_engine, ready_target, script_calls, shop, start_run,
    wait_terminal,
)

BOTH = ["authentication_abuse", "unauthorized_resource_access"]
ACTIONS = ["temporary_rate_limit", "suspend_test_account"]


def authorize(api, target_id, scenario_ids=BOTH, minutes=60, max_runs=3):
    response = api.post(f"{API}/targets/{target_id}/authorizations", json={
        "scenario_ids": scenario_ids, "duration_minutes": minutes, "acknowledgement": True, "max_runs": max_runs,
    })
    assert response.status_code == 201, response.text
    return response.json()


def detail(api, target_id):
    return api.get(f"{API}/targets/{target_id}").json()


def problems(target, **overrides):
    kwargs = dict(scenarios=BOTH, actions=ACTIONS, shop_url=URL, at=datetime.now(timezone.utc),
                  min_minutes=30, runs_needed=2)
    kwargs.update(overrides)
    return demo.preflight_problems(target, **kwargs)


def test_a_verified_and_authorized_target_is_ready(api):
    target = ready_target(api, authorize=False)
    authorize(api, target["id"])
    current = detail(api, target["id"])
    assert problems(current) == []
    # The same target, checked the way the tool's `lab` step does before demonstrations 1 and 2.
    assert problems(current, shop_url=URL + "/") == []


def test_every_problem_is_listed_before_any_traffic(api):
    target = ready_target(api)          # authorized for authentication_abuse only, 30 minutes, 3 runs
    found = problems(detail(api, target["id"]), shop_url="http://127.0.0.1:8081", min_minutes=45, runs_needed=4)
    text = "\n".join(found)
    assert "SHOPCLOUD_URL is http://127.0.0.1:8081, but the target is registered at http://127.0.0.1:8090" in text
    assert "does not name unauthorized_resource_access" in text
    assert "3 run(s) left; 4 needed" in text
    assert "ends in" in text and "at least 45 are needed" in text
    assert len(found) == 4


def test_no_authorization_or_a_revoked_one_stops_the_tool(api):
    target = ready_target(api, authorize=False)
    assert "no active authorization; an admin authorizes the experiment in Target Management" in problems(
        detail(api, target["id"]))
    auth = authorize(api, target["id"])
    assert api.post(f"{API}/targets/{target['id']}/authorizations/{auth['id']}/revoke").status_code == 200
    assert any("no active authorization" in p for p in problems(detail(api, target["id"])))


def test_a_used_up_or_nearly_expired_authorization_stops_the_tool(api):
    target = ready_target(api, authorize=False)
    authorize(api, target["id"], max_runs=1)
    current = detail(api, target["id"])
    assert any("1 run(s) left; 2 needed" in p for p in problems(current))
    assert problems(current, runs_needed=1) == []
    later = datetime.now(timezone.utc) + timedelta(minutes=45)   # 15 minutes left by then
    assert any("at least 30 are needed" in p for p in problems(current, runs_needed=1, at=later))


def test_unverified_telemetry_and_capabilities_stop_the_tool(api):
    target = api.post(f"{API}/targets", json={
        "name": "shop-unverified", "kind": "shopcloud", "base_url": URL, "integration_key": KEY,
        "control_token": TOKEN,
    }).json()
    found = problems(detail(api, target["id"]))
    text = "\n".join(found)
    assert "the connection is not verified" in text
    assert "the telemetry is not verified" in text
    assert "scenario:authentication_abuse is not supported" in text
    assert "no active authorization" in text


def test_an_unhealthy_target_is_reported_with_the_tunnel_hint():
    target = {"base_url": URL, "status": "verified", "telemetry_verified_at": "2026-12-06T10:00:00Z",
              "health_status": "unreachable", "last_health_error": "connection refused", "capability_checks": [],
              "active_authorization": None}
    found = problems(target, scenarios=[], actions=[])
    assert found[0] == "the last health check says unreachable: connection refused (is the tunnel up?)"


def test_applied_responses_are_found_until_cleanup_undoes_them(api, shop):
    target = ready_target(api)
    run = start_run(api, target["lab_id"])
    run_id = wait_terminal(api, run.json()["id"])["id"]
    incident = api.get(f"{API}/incidents", params={"run_id": run_id}).json()[0]
    response = api.post(f"{API}/incidents/{incident['id']}/responses").json()
    assert api.post(f"{API}/responses/{response['id']}/approve").json()["status"] == "verified"

    listed = api.get(f"{API}/responses", params={"limit": 1000}).json()
    applied = demo.applied_on_lab(listed, target["lab_id"])
    assert [(a["id"], a["action"], a["status"]) for a in applied] == [
        (response["id"], "temporary_rate_limit", "verified")]
    assert demo.applied_on_lab(listed, "another-lab") == []
    # ...so the next demonstration's pre-flight would refuse to start on this lab.

    assert api.post(f"{API}/runs/{run_id}/cleanup").json()["status"] == "cleaned_up"
    listed = api.get(f"{API}/responses", params={"limit": 1000}).json()
    assert demo.applied_on_lab(listed, target["lab_id"]) == []
    assert api.get(f"{API}/responses/{response['id']}").json()["status"] == "reverted"


def test_the_target_record_in_the_evidence_holds_no_secret(api, tmp_path):
    target = ready_target(api, authorize=False)
    authorize(api, target["id"])
    record = demo.target_record(detail(api, target["id"]))
    text = json.dumps(record, default=str)
    assert KEY not in text and TOKEN not in text
    assert "acknowledgement" not in text   # the consent text stays in the audit log, not the evidence
    assert record["instance_id"] == "shop-1" and record["base_url"] == URL
    assert record["authorization"]["scenario_ids"] == BOTH
    assert {"scenario:unauthorized_resource_access", "response:suspend_test_account"} <= set(
        record["supported_capabilities"])
    path = tmp_path / "record.json"
    path.write_text(json.dumps(record, indent=2, default=str), encoding="utf-8")
    assert check_evidence.check_file(path) == []


def test_lab_kind_and_evidence_names():
    assert demo.is_registered({"environment": "external"})
    assert not demo.is_registered({"environment": "docker"})
    assert not demo.is_registered({})
    # The bundled lab keeps the names of demonstrations 1 and 2.
    assert demo.evidence_name("d1", None) == "demo1-authentication-abuse"
    assert demo.evidence_name("d2", None) == "demo2-unauthorized-resource-access"
    target = {"name": "shopcloud-ec2"}
    assert demo.evidence_name("d1", target) == "demo3-shopcloud-ec2-authentication-abuse"
    assert demo.evidence_name("d2", target) == "demo3-shopcloud-ec2-unauthorized-resource-access"
