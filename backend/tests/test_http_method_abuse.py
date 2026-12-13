"""Tests for the http_method_abuse scenario: its definition, its script, the
http_method_abuse rule and the "methods remain refused" verification.

No Docker: the script runs for real against a small local HTTP server that plays
ShopCloud's product list, and the API tests use the fake adapter and fake target.
"""
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "tools"))

import evaluate  # noqa: E402
from app.detection.rules import RuleError, load_rule, load_rules  # noqa: E402
from app.lab_manager.target import HttpTargetClient  # noqa: E402
from app.scenario_engine import runner  # noqa: E402
from app.scenario_engine.engine import ScenarioEngine  # noqa: E402
from app.scenario_engine.runner import RunResult  # noqa: E402
from app.scenario_engine.verification import run_verification  # noqa: E402
from app.schemas.scenario import load_scenario  # noqa: E402

from conftest import FakeAdapter, FakeTarget  # noqa: E402
from test_runs_api import (  # noqa: E402,F401
    API,
    _clear_active_labs,
    adapter,
    client,
    file_engine,
    patch_script,
    rdb,
    running_lab,
    start_run,
    target,
    wait_terminal,
)
from test_unauthorized_resource_access import add_records, detect, log_record, make_run  # noqa: E402

SCENARIO_ID = "http_method_abuse"
SCRIPT = ROOT / "scenarios" / "scripts" / f"{SCENARIO_ID}.py"
METHODS = ("PUT", "PATCH", "DELETE")


@pytest.fixture
def scenario():
    return ScenarioEngine(ROOT / "scenarios", {"shopcloud"}).get(SCENARIO_ID)


# --- the scenario and the rule ----------------------------------------------
def test_scenario_file_is_valid():
    scenario = load_scenario(ROOT / "scenarios" / f"{SCENARIO_ID}.yaml", allowed_targets={"shopcloud"})
    assert (scenario.target, scenario.type) == ("shopcloud", "application")
    assert scenario.execution.parameters["attempts"] == 9
    assert (scenario.detection.rule, scenario.detection.threshold, scenario.detection.window_seconds) == (
        "http_method_abuse", 5, 60)
    # ShopCloud's own 405 prevents the change: no response action is claimed.
    assert scenario.response is None
    assert scenario.cleanup.steps == ["reset_target_state"]


def test_rule_loads():
    rule = load_rule(ROOT / "rules" / "http_method_abuse.yaml")
    assert rule.event_type == "method_not_allowed"
    assert rule.group_fields == ["source_ip", "raw.path"]
    assert rule.match == {"raw.status": 405, "raw.method": ["PUT", "PATCH", "DELETE"]}
    assert (rule.default_threshold, rule.default_window_seconds) == (5, 60)


def test_the_other_rules_still_load_with_single_values():
    rules = load_rules(ROOT / "rules")
    assert set(rules) == {"http_method_abuse", "repeated_access_denied", "repeated_failed_logins",
                          "suspicious_container_process", "suspicious_iam_policy_change"}
    assert rules["repeated_access_denied"].match == {"raw.status": 403}


@pytest.mark.parametrize("value", ["[]", "[[PUT]]", "{a: b}"])
def test_a_match_value_that_is_not_a_value_or_a_list_of_values_is_rejected(tmp_path, value):
    text = (ROOT / "rules" / "http_method_abuse.yaml").read_text(encoding="utf-8")
    path = tmp_path / "http_method_abuse.yaml"
    path.write_text(text.replace("[PUT, PATCH, DELETE]", value), encoding="utf-8")
    with pytest.raises(RuleError):
        load_rule(path)


# --- detection ----------------------------------------------------------------
def refusals(count, *, path="/api/products", start=0, spacing=1, methods=METHODS):
    return [
        log_record("method_not_allowed", 405, username=None, path=path, offset=start + i * spacing,
                   method=methods[i % len(methods)])
        for i in range(count)
    ]


def test_four_refusals_raise_no_alert(db, scenario):
    run = make_run(db)
    add_records(db, run, refusals(4))
    assert detect(db, run, scenario) == []


def test_five_refusals_with_mixed_methods_raise_one_alert(db, scenario):
    run = make_run(db)
    add_records(db, run, refusals(5))
    alerts = detect(db, run, scenario)
    assert [(a.rule_id, a.severity, a.event_count) for a in alerts] == [("http_method_abuse", "medium", 5)]
    assert "raw.path=/api/products" in alerts[0].title
    assert {e.action for e in alerts[0].events} == {f"{m} /api/products" for m in METHODS}
    assert alerts[0].incident_id is not None
    assert detect(db, run, scenario) == []  # a second pass adds nothing


def test_refusals_spread_over_more_than_the_window_do_not_alert(db, scenario):
    run = make_run(db)
    add_records(db, run, refusals(5, spacing=20))
    assert detect(db, run, scenario) == []


def test_refusals_are_counted_per_endpoint(db, scenario):
    run = make_run(db)
    add_records(db, run, refusals(4) + refusals(4, path="/api/orders", start=4))
    assert detect(db, run, scenario) == []


def test_normal_requests_and_other_refusals_do_not_count(db, scenario):
    run = make_run(db)
    records = []
    for i, (event, status) in enumerate([
        ("products_listed", 200), ("access_denied", 401), ("access_denied", 403), ("not_found", 404),
    ]):
        records += [log_record(event, status, username=None, path="/api/products", offset=i * 10 + n)
                    for n in range(10)]
    add_records(db, run, records)
    assert detect(db, run, scenario) == []


@pytest.mark.parametrize("method", METHODS)
def test_each_watched_method_alone_raises_the_alert(db, scenario, method):
    run = make_run(db)
    add_records(db, run, refusals(5, methods=(method,)))
    assert [a.event_count for a in detect(db, run, scenario)] == [5]


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS", "POST", "GET"])
def test_other_refused_methods_do_not_count(db, scenario, method):
    run = make_run(db)
    add_records(db, run, refusals(20, methods=(method,)))
    assert detect(db, run, scenario) == []


def test_head_and_options_do_not_top_up_a_count_below_the_threshold(db, scenario):
    run = make_run(db)
    add_records(db, run, refusals(4) + refusals(10, start=4, methods=("HEAD", "OPTIONS")))
    assert detect(db, run, scenario) == []
    # Nor are they part of the evidence once the threshold is reached.
    other = make_run(db)
    add_records(db, other, refusals(5) + refusals(10, start=5, methods=("HEAD", "OPTIONS")))
    (alert,) = detect(db, other, scenario)
    assert alert.event_count == 5 and {e.raw["method"] for e in alert.events} == set(METHODS)


def test_the_evaluation_tool_counts_the_same_methods_as_the_rule():
    rule = load_rule(ROOT / "rules" / "http_method_abuse.yaml")
    assert list(evaluate.HTTP_METHOD_ABUSE_METHODS) == rule.match["raw.method"]

    def row(method):
        events = [{"event_type": "method_not_allowed", "source_ip": "172.20.0.5", "action": f"{method} /api/products",
                   "timestamp": f"2026-12-13T12:00:0{i}Z"} for i in range(5)]
        check = {"rule": rule.id, "threshold": 5, "window_seconds": 60}
        return evaluate.false_positive_table({"events": events, "report": {"detection": {"rules": [check]}}})["per_rule"][0]

    assert [(row(m)["benign_events"], row(m)["peak_in_one_window"]) for m in METHODS] == [(5, 5)] * 3
    assert [(row(m)["benign_events"], row(m)["peak_in_one_window"]) for m in ("HEAD", "OPTIONS")] == [(0, 0)] * 2


# --- the script, run for real against a local stand-in for ShopCloud --------
class _Shop(BaseHTTPRequestHandler):
    write_status = 405
    list_status = 200
    changes = False      # a broken shop: refuses with 405 but changes the products anyway
    products: list = []
    seen: list = []

    def log_message(self, *args):
        pass

    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(type(self).list_status, {"products": type(self).products})

    def _write(self):
        shop = type(self)
        shop.seen.append((self.command, self.path, int(self.headers.get("Content-Length") or 0),
                          self.headers.get("Authorization")))
        if shop.changes:
            shop.products = []
        self._send(shop.write_status, {})

    do_PUT = do_PATCH = do_DELETE = _write


@pytest.fixture
def shop():
    _Shop.write_status, _Shop.list_status, _Shop.changes = 405, 200, False
    _Shop.products, _Shop.seen = [{"id": 1, "name": "Keyboard"}], []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Shop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def run_script(base_url, attempts=9):
    return runner.execute_script(SCRIPT, base_url, {"attempts": attempts, "interval_seconds": 0}, timeout_seconds=30)


def test_script_sends_only_bounded_bodyless_requests_to_the_product_list(shop):
    result = run_script(shop)
    assert result.outcome == "completed", result.error
    summary = result.summary
    assert (summary["attempts_sent"], summary["refused_405"], summary["other"]) == (9, 9, 0)
    assert summary["products_unchanged"] is True and summary["method_control_failed"] is False
    # No body, no login, one fixed path.
    assert _Shop.seen == [(method, "/api/products", 0, None) for method in METHODS * 3]


def test_script_stops_at_the_first_accepted_request(shop):
    _Shop.write_status = 200
    result = run_script(shop)
    assert result.outcome == "failed" and "method control failed" in result.error
    assert result.summary["method_control_failed"] is True
    assert result.summary["accepted_2xx"] == 1 and len(_Shop.seen) == 1


def test_script_fails_when_refusals_are_not_405(shop):
    _Shop.write_status = 403
    result = run_script(shop)
    assert result.outcome == "failed"
    assert result.summary["other"] == 9 and result.summary["method_control_failed"] is False


def test_script_fails_when_the_products_changed(shop):
    _Shop.changes = True
    result = run_script(shop)
    assert result.outcome == "failed"
    assert result.summary["products_unchanged"] is False and result.summary["method_control_failed"] is True


def test_script_sends_nothing_when_there_is_no_product_list(shop):
    _Shop.list_status = 404
    result = run_script(shop)
    assert result.outcome == "failed"
    assert result.summary["attempts_sent"] == 0 and _Shop.seen == []


def test_script_does_not_follow_redirects():
    hits = []

    class Elsewhere(_Shop):
        def _hit(self):
            hits.append(self.path)
            self._send(405, {})

        do_GET = do_PUT = do_PATCH = do_DELETE = _hit

    elsewhere = ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)

    class Redirector(_Shop):
        # The product list is answered, so the script goes on to send the methods.
        def do_GET(self):
            self._send(200, {"products": []})

        def _redirect(self):
            self.send_response(303)  # what urllib would follow with a GET
            self.send_header("Location", f"http://127.0.0.1:{elsewhere.server_port}/stolen")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_PUT = do_PATCH = do_DELETE = _redirect

    redirector = ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    for server in (elsewhere, redirector):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = run_script(f"http://127.0.0.1:{redirector.server_port}", attempts=3)
    finally:
        for server in (elsewhere, redirector):
            server.shutdown()
            server.server_close()
    assert result.outcome == "failed" and result.summary["other"] == 3
    assert hits == []


# --- verification -------------------------------------------------------------
def test_verification_sends_each_method_once_and_needs_no_account(shop, scenario):
    result = run_verification(scenario, HttpTargetClient(shop, "unused-token"), {})
    assert result["passed"] is True and result["still_refused"] is True
    assert result["products_unchanged"] is True
    assert result["received"] == {"statuses": {"PUT": 405, "PATCH": 405, "DELETE": 405}}
    assert [seen[0] for seen in _Shop.seen] == list(METHODS)


def test_verification_fails_when_a_method_is_accepted(shop, scenario):
    _Shop.write_status = 204
    result = run_verification(scenario, HttpTargetClient(shop, "unused-token"), {})
    assert result["passed"] is False and result["still_refused"] is False
    assert len(_Shop.seen) == 1  # it stopped there


def test_verification_fails_when_the_products_change(shop, scenario):
    _Shop.changes = True
    result = run_verification(scenario, HttpTargetClient(shop, "unused-token"), {})
    assert result["passed"] is False and result["products_unchanged"] is False


def test_verification_that_cannot_read_the_products_is_not_passed(shop, scenario):
    _Shop.list_status = 500
    result = run_verification(scenario, HttpTargetClient(shop, "unused-token"), {})
    assert result["passed"] is False and "no product list" in result["error"]
    assert _Shop.seen == []


@pytest.mark.parametrize("broken", ["accepts the method", "changes the products"])
def test_nothing_more_is_sent_once_the_script_found_the_control_broken(shop, scenario, broken):
    if broken == "accepts the method":
        _Shop.write_status = 200
    else:
        _Shop.changes = True
    summary = run_script(shop).summary
    assert summary["method_control_failed"] is True
    sent = list(_Shop.seen)

    result = run_verification(scenario, HttpTargetClient(shop, "unused-token"), {}, summary)
    assert _Shop.seen == sent  # no further PUT, PATCH or DELETE
    assert result["passed"] is False and result["still_refused"] is False and result["skipped"] is True
    assert "not run" in result["error"]


# --- through the API ------------------------------------------------------------
def good_summary():
    return {"scenario": SCENARIO_ID, "attempts_sent": 9, "refused_405": 9, "other": 0, "errors": 0,
            "products_unchanged": True, "method_control_failed": False}


def test_run_raises_the_alert_and_records_the_verification(client, rdb, adapter, target, monkeypatch):
    patch_script(monkeypatch, RunResult("completed", good_summary(), None))
    lab = running_lab(client)
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    records = refusals(9)
    for i, record in enumerate(records):
        record["timestamp"] = (now + timedelta(milliseconds=10 * i)).isoformat().replace("+00:00", "Z")
    adapter.log_text = "\n".join(json.dumps(record) for record in records)

    response = start_run(client, lab["id"], SCENARIO_ID)
    assert response.status_code == 201, response.text
    run = wait_terminal(client, response.json()["id"])
    assert run["status"] == "completed", run
    assert run["summary"]["verification"]["passed"] is True
    assert target.method_checks == 1
    assert target.logins == []  # the scenario needs no account

    alerts = client.get(f"{API}/alerts", params={"run_id": run["id"]}).json()
    assert [(a["rule_id"], a["event_count"]) for a in alerts] == [("http_method_abuse", 9)]
    incident = client.get(f"{API}/incidents/{alerts[0]['incident_id']}").json()
    # A medium alert (40) and four events over the threshold (2 each). The fake records are
    # stamped after the incident opens, which adds "ongoing activity"; the real lab's are not
    # (test_http_method_abuse_integration.py checks the whole score, 48).
    report = client.get(f"{API}/runs/{run['id']}/report").json()
    points = {f["key"]: f["points"] for f in client.get(f"{API}/incidents/{incident['id']}/risk").json()["history"][-1]["factors"]}
    assert (points["severity"], points["volume"]) == (40, 8)

    # There is no response to request, and the report says what was checked instead.
    refused = client.post(f"{API}/incidents/{incident['id']}/responses")
    assert refused.status_code == 409, refused.text
    assert report["post_run_verification"]["check"] == "methods_remain_refused"
    assert report["responses"] == []


def test_a_run_whose_script_saw_an_accepted_method_fails_and_skips_the_check(client, rdb, target, monkeypatch):
    broken = {**good_summary(), "attempts_sent": 1, "refused_405": 0, "other": 1, "accepted_2xx": 1,
              "method_control_failed": True}
    patch_script(monkeypatch, RunResult("failed", broken, "script exited with code 2: method control failed"))
    lab = running_lab(client)
    run = wait_terminal(client, start_run(client, lab["id"], SCENARIO_ID).json()["id"])
    assert run["status"] == "failed" and "method control failed" in run["error"]
    assert target.method_checks == 0  # the engine sent none of the methods
    assert run["summary"]["verification"]["skipped"] is True
    assert run["summary"]["verification"]["passed"] is False
