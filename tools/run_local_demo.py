"""Run the local ShopCloud demonstrations end to end through CloudAttackLab's API, and record evidence.

    python tools/run_local_demo.py lab   # check the bundled lab; start it through the Lab Manager if needed
    python tools/run_local_demo.py d1    # demonstration 1: authentication_abuse  (docs/demos/local-authentication-abuse.md)
    python tools/run_local_demo.py d2    # demonstration 2: unauthorized_resource_access
                                         #   (docs/demos/local-unauthorized-resource-access.md)

Runs inside WSL with the project's Python environment (it needs httpx):

    ~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py d1

Two local test users act in the workflow, so separation of duties holds: an operator who runs the
scenario and requests the response, and a different approver who approves it. Their names and
passwords are read from a private file (default ~/cal-demo-credentials, override with
CAL_DEMO_CREDENTIALS), never from the command line:

    DEMO_OPERATOR=demo-operator
    DEMO_OPERATOR_PASSWORD=...
    DEMO_APPROVER=demo-approver
    DEMO_APPROVER_PASSWORD=...

Nothing secret is printed or written: the evidence holds no cookies, session tokens or passwords.
Verification and the independent checks only ever send a deliberately wrong password; demonstration 2
logs in once as the lab's synthetic test account (its published seed password,
docs/shopcloud-interface.md section 2) to show that its open session is revoked.

Evidence goes to docs/demos/evidence/<demo>-<UTC time>.json (override with --out-dir). Both runs end
with the scenario's cleanup, so the lab is back at its baseline afterwards.

Only run this against the bundled lab: it sends attack traffic to it.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
API = os.environ.get("CAL_API", "http://127.0.0.1:8000/api/v1")
SHOP = os.environ.get("SHOPCLOUD_URL", "http://127.0.0.1:8081")   # the bundled lab's ShopCloud
LAB_NAME = os.environ.get("CAL_DEMO_LAB", "evaluation")
SEEDED_ACCOUNTS = {"lab_user": "lab-user-pass", "lab_restricted": "lab-restricted-pass"}  # synthetic seed data
WRONG = "deliberately-wrong-password-for-demo"
TERMINAL = {"completed", "incomplete", "failed", "cleaned_up"}


def creds() -> dict[str, str]:
    path = Path(os.environ.get("CAL_DEMO_CREDENTIALS", Path.home() / "cal-demo-credentials"))
    values = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


class Session:
    """One logged-in user (session cookie plus the CSRF header the dashboard sends)."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.http = httpx.Client(base_url=API, timeout=900)
        response = self.http.post("/auth/login", json={"username": username, "password": password})
        response.raise_for_status()
        self.csrf = response.json()["csrf_token"]

    def get(self, path, **kw):
        response = self.http.get(path, **kw)
        response.raise_for_status()
        return response.json()

    def post_raw(self, path, body=None) -> httpx.Response:
        return self.http.post(path, json=body, headers={"X-CSRF-Token": self.csrf})

    def post(self, path, body=None):
        response = self.post_raw(path, body)
        if response.status_code not in (200, 201):
            raise RuntimeError(f"POST {path} as {self.username}: HTTP {response.status_code} {response.text[:500]}")
        return response.json() if response.content else None


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_lab(session: Session) -> dict:
    row = next(l for l in session.get("/labs") if l["name"] == LAB_NAME)
    detail = session.get(f"/labs/{row['id']}")
    states = {c["service"]: c["state"] for c in detail.get("containers", [])}
    healthy = (detail.get("target_health") or {}).get("healthy")
    print(f"lab {LAB_NAME}: status={detail['status']} containers={states} target_healthy={healthy}")
    required = {s: v for s, v in states.items() if s != "falco"}  # Falco is optional (FALCO_ENABLED)
    if detail["status"] != "running" or not healthy or any(v != "running" for v in required.values()):
        print("starting the lab through the Lab Manager (docker compose up --build) ...")
        session.post(f"/labs/{detail['id']}/start")
        detail = session.get(f"/labs/{row['id']}")
        print(f"lab {LAB_NAME}: status={detail['status']} "
              f"target_healthy={(detail.get('target_health') or {}).get('healthy')}")
    return detail


def run_scenario(session: Session, lab_id: str, scenario_id: str) -> dict:
    run = session.post(f"/labs/{lab_id}/runs", {"scenario_id": scenario_id})
    print(f"run {run['id']} ({scenario_id}) started")
    for _ in range(300):
        run = session.get(f"/runs/{run['id']}")
        if run["status"] in TERMINAL:
            break
        time.sleep(2)
    print(f"run {run['id']} {run['status']}")
    if run["status"] != "completed":
        raise RuntimeError(f"the run did not complete: {run.get('error')}")
    return run


def raw_evidence(session: Session, alert_detail: dict) -> dict:
    """The original ShopCloud records behind the alert: event names, HTTP statuses, and one sample."""
    details = [session.get(f"/events/{e['event_id']}") for e in alert_detail["events"]]
    names: dict[str, int] = {}
    statuses: dict[str, int] = {}
    for d in details:
        raw = d.get("raw") or {}
        names[str(raw.get("event"))] = names.get(str(raw.get("event")), 0) + 1
        statuses[str(raw.get("status"))] = statuses.get(str(raw.get("status")), 0) + 1
    sample = details[0] if details else {}
    return {"alert_evidence_raw_event_names": names, "alert_evidence_http_statuses": statuses,
            "alert_evidence_sample": {k: sample.get(k) for k in (
                "event_id", "timestamp", "source", "event_type", "severity", "source_ip", "username", "resource",
                "message", "raw_event_reference", "schema_version", "raw")}}


def incident_bundle(session: Session, run_id: str) -> dict:
    events = session.get("/events", params={"run_id": run_id, "limit": 1000})
    alerts = session.get("/alerts", params={"run_id": run_id})
    if not alerts:
        raise RuntimeError("the run raised no alert")
    incident_id = alerts[0]["incident_id"]
    alert_detail = session.get(f"/alerts/{alerts[0]['id']}")
    incident = session.get(f"/incidents/{incident_id}")
    by_type: dict[str, int] = {}
    for event in events:
        by_type[event["event_type"]] = by_type.get(event["event_type"], 0) + 1
    return {
        "events": {"count": len(events), "by_type": by_type, **raw_evidence(session, alert_detail),
                   "alert_evidence_usernames": sorted({e.get("username") for e in alert_detail["events"]
                                                       if e.get("username")})},
        "alerts": [{k: a.get(k) for k in ("id", "rule_id", "severity", "title", "description", "event_count",
                                          "first_event_at", "last_event_at", "incident_id")} for a in alerts],
        "incident": {k: incident.get(k) for k in ("id", "title", "status", "risk_score", "risk_level",
                                                   "risk_explanation", "correlation_key", "created_at")},
        "risk_history": session.get(f"/incidents/{incident_id}/risk"),
    }


def request_plan(operator: Session, incident_id: str, action: str) -> dict:
    """Recommendations -> draft plan -> submitted plan, as the operator (the dashboard's path)."""
    recommendations = operator.post(f"/incidents/{incident_id}/recommendations")
    chosen = [r for r in recommendations if r["action"] == action and not r["blocked_reason"]]
    if not chosen:
        raise RuntimeError(f"no unblocked {action} recommendation: {recommendations}")
    plan = operator.post(f"/incidents/{incident_id}/plans", {"recommendation_ids": [chosen[0]["id"]]})
    plan = operator.post(f"/plans/{plan['id']}/submit")
    print(f"plan {plan['id']} submitted by {operator.username}: {plan['status']}")
    attempt = operator.post_raw(f"/plans/{plan['id']}/approve", {"reason": "self-approval attempt"})
    return {"recommendations": recommendations, "plan_submitted": plan,
            "self_approval_attempt": {"by": operator.username, "status_code": attempt.status_code,
                                      "body": attempt.json() if attempt.content else None}}


def approve(approver: Session, plan_id: str, reason: str) -> dict:
    plan = approver.post(f"/plans/{plan_id}/approve", {"reason": reason})
    print(f"plan {plan_id} approved by {approver.username}: {plan['status']}")
    return plan


def audit_trail(session: Session, response_id: str) -> list:
    rows = session.get("/audit", params={"object_type": "response_action", "object_id": response_id})
    return [{k: r.get(k) for k in ("timestamp", "actor", "action", "detail")} for r in reversed(rows)]


def shop_login(username: str, password: str) -> dict:
    response = httpx.post(f"{SHOP}/api/login", json={"username": username, "password": password}, timeout=10)
    return {"status": response.status_code, "body": {k: v for k, v in response.json().items() if k != "token"}}


def run_record(run: dict) -> dict:
    return {k: run.get(k) for k in ("id", "scenario_id", "scenario_version", "status", "started_at", "finished_at",
                                    "summary", "error")}


def demo1(operator: Session, approver: Session) -> dict:
    lab = ensure_lab(operator)
    started = now()
    run = run_scenario(operator, lab["id"], "authentication_abuse")
    bundle = incident_bundle(operator, run["id"])
    incident_id = bundle["incident"]["id"]
    flow = request_plan(operator, incident_id, "temporary_rate_limit")
    plan = approve(approver, flow["plan_submitted"]["id"], "Demo 1: approved rate limit for the brute-force incident")
    action = plan["actions"][0]
    response = operator.get(f"/responses/{action['id']}")
    incident_after = operator.get(f"/incidents/{incident_id}")
    cleanup = operator.post(f"/runs/{run['id']}/cleanup")
    after_cleanup = operator.get(f"/responses/{action['id']}")
    return {
        "demonstration": "local authentication abuse", "executed_at": started, "lab": lab["name"],
        "target": f"bundled lab ShopCloud ({SHOP})",
        "users": {"requester": operator.username, "approver": approver.username},
        "run": run_record(run), **bundle, **flow, "plan_approved": plan, "response": response,
        "risk_after_response": {k: incident_after.get(k) for k in ("risk_score", "risk_level", "risk_explanation")},
        "cleanup": {"run_status": cleanup.get("status"), "response_status_after": after_cleanup["status"],
                    "rollback_result": after_cleanup.get("rollback_result")},
        "audit": audit_trail(operator, action["id"]),
    }


def demo2(operator: Session, approver: Session) -> dict:
    lab = ensure_lab(operator)
    started = now()
    run = run_scenario(operator, lab["id"], "unauthorized_resource_access")
    bundle = incident_bundle(operator, run["id"])
    incident_id = bundle["incident"]["id"]
    accounts = bundle["events"]["alert_evidence_usernames"]
    print(f"accounts in the evidence: {accounts} (seeded test accounts: {sorted(SEEDED_ACCOUNTS)})")
    if len(accounts) != 1 or accounts[0] not in SEEDED_ACCOUNTS:
        raise RuntimeError(f"the evidence does not name exactly one seeded test account: {accounts}")
    account = accounts[0]
    flow = request_plan(operator, incident_id, "suspend_test_account")
    # An open session of the synthetic test account, to show that the suspension revokes it.
    token = httpx.post(f"{SHOP}/api/login", json={"username": account, "password": SEEDED_ACCOUNTS[account]},
                       timeout=10).json().get("token")
    before_orders = httpx.get(f"{SHOP}/api/orders", headers={"Authorization": f"Bearer {token}"}, timeout=10)
    plan = approve(approver, flow["plan_submitted"]["id"], "Demo 2: approved suspension of the probing test account")
    action = plan["actions"][0]
    response = operator.get(f"/responses/{action['id']}")
    after_orders = httpx.get(f"{SHOP}/api/orders", headers={"Authorization": f"Bearer {token}"}, timeout=10)
    wrong_while_suspended = shop_login(account, WRONG)
    rollback = approver.post(f"/responses/{action['id']}/rollback", {"reason": "Demo 2: roll back the suspension"})
    print(f"rollback: {rollback['status']}")
    wrong_after_rollback = shop_login(account, WRONG)
    incident_after = operator.get(f"/incidents/{incident_id}")
    cleanup = operator.post(f"/runs/{run['id']}/cleanup")
    after_cleanup = operator.get(f"/responses/{action['id']}")
    return {
        "demonstration": "local unauthorized resource access", "executed_at": started, "lab": lab["name"],
        "target": f"bundled lab ShopCloud ({SHOP})",
        "users": {"requester": operator.username, "approver": approver.username},
        "run": run_record(run), **bundle, "affected_account": account, **flow, "plan_approved": plan,
        "response": response,
        "independent_checks": {
            "session_before_suspension": {"GET /api/orders": before_orders.status_code},
            "same_session_after_suspension": {"GET /api/orders": after_orders.status_code},
            "wrong_login_while_suspended": wrong_while_suspended,
            "wrong_login_after_rollback": wrong_after_rollback,
        },
        "rollback": rollback,
        "risk_after_rollback": {k: incident_after.get(k) for k in ("risk_score", "risk_level", "risk_explanation")},
        "cleanup": {"run_status": cleanup.get("status"), "response_status_after": after_cleanup["status"]},
        "audit": audit_trail(operator, action["id"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("step", choices=("lab", "d1", "d2"))
    parser.add_argument("--out-dir", type=Path, default=ROOT / "docs" / "demos" / "evidence")
    args = parser.parse_args()
    c = creds()
    operator = Session(c["DEMO_OPERATOR"], c["DEMO_OPERATOR_PASSWORD"])
    if args.step == "lab":
        ensure_lab(operator)
        return
    approver = Session(c["DEMO_APPROVER"], c["DEMO_APPROVER_PASSWORD"])
    evidence = demo1(operator, approver) if args.step == "d1" else demo2(operator, approver)
    name = "demo1-authentication-abuse" if args.step == "d1" else "demo2-unauthorized-resource-access"
    args.out_dir.mkdir(parents=True, exist_ok=True)
    path = args.out_dir / f"{name}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json"
    path.write_text(json.dumps(evidence, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"evidence written: {path}")


if __name__ == "__main__":
    main()
