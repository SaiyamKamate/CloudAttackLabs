"""Integration test: the whole http_method_abuse path against the real lab.

Starts the real Docker lab, runs the scenario through the API with the real
script, collects ShopCloud's real logs, and checks the alert, its linked events,
the incident, the "methods remain refused" verification and cleanup. Opt-in:

    pytest -m integration

Needs Docker and free port 8081.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from test_scenario_integration import API, client, wait_terminal  # noqa: E402,F401

pytestmark = pytest.mark.integration

SCENARIO_ID = "http_method_abuse"


def test_http_method_abuse_against_the_real_lab(client):
    lab = client.post(f"{API}/labs", json={"name": "it-methods", "target": "shopcloud"}).json()
    assert client.post(f"{API}/labs/{lab['id']}/start").status_code == 200, "lab should start"

    response = client.post(f"{API}/labs/{lab['id']}/runs", json={"scenario_id": SCENARIO_ID})
    assert response.status_code == 201, response.text
    run = wait_terminal(client, response.json()["id"])

    assert run["status"] == "completed", run
    summary = run["summary"]
    assert (summary["attempts_sent"], summary["refused_405"], summary["other"]) == (9, 9, 0)
    assert summary["products_unchanged"] is True and summary["method_control_failed"] is False

    verification = summary["verification"]
    assert verification["passed"] is True, verification
    assert verification["received"] == {"statuses": {"PUT": 405, "PATCH": 405, "DELETE": 405}}

    alerts = client.get(f"{API}/alerts", params={"run_id": run["id"]}).json()
    assert [(a["rule_id"], a["event_count"]) for a in alerts] == [("http_method_abuse", 9)]
    detail = client.get(f"{API}/alerts/{alerts[0]['id']}").json()
    assert len(detail["events"]) == 9
    assert all(e["raw_event_reference"].startswith("docker:shopcloud:") for e in detail["events"])
    incident = client.get(f"{API}/incidents/{alerts[0]['incident_id']}").json()
    assert (incident["risk_score"], incident["risk_level"]) == (48, "medium")

    cleanup = client.post(f"{API}/runs/{run['id']}/cleanup")
    assert cleanup.status_code == 200 and cleanup.json()["status"] == "cleaned_up"
    assert client.post(f"{API}/labs/{lab['id']}/stop").status_code == 200
