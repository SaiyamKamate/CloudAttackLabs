"""Run the ShopCloud demonstrations end to end through CloudAttackLab's API, and record evidence.

    python tools/run_local_demo.py lab   # check the lab (bundled: start it if needed; registered: pre-flight only)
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

Two kinds of lab (CAL_DEMO_LAB names it):

- the bundled lab (default `evaluation`, ShopCloud on SHOPCLOUD_URL=http://127.0.0.1:8081). The tool
  starts it through the Lab Manager when it is down. Unchanged since demonstrations 1 and 2.
- a registered target's lab, for example CAL_DEMO_LAB="shopcloud-ec2 (external)" with
  SHOPCLOUD_URL=http://127.0.0.2:8090 (docs/demos/ec2-shopcloud.md). The tool never starts or stops
  anything there. Before every demonstration it refuses to send traffic unless: SHOPCLOUD_URL is the
  target's registered URL, the target answers through the platform's health check, connection and
  telemetry are verified, the scenario and the response are `supported` capabilities, an active
  authorization (granted by an admin) names the scenario with a run left and at least
  CAL_DEMO_MIN_AUTH_MINUTES (default 30) minutes to go, and no earlier response is still applied on
  that lab. While that authorization is still active it then verifies the response a second time
  (`reverify`), undoes it (cleanup, or rollback for demonstration 2) and confirms that nothing is left
  applied. Revoking the authorization afterwards is a separate, manual step.

Evidence goes to docs/demos/evidence/<name>-<UTC time>.json (override with --out-dir). Every run ends
with the scenario's cleanup, so the lab is back at its baseline afterwards. Check evidence with
tools/check_evidence.py before committing it.

Only run this against the bundled lab or a registered lab target that you control and have
authorized: it sends attack traffic to it.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

import httpx

ROOT = Path(__file__).resolve().parents[1]
API = os.environ.get("CAL_API", "http://127.0.0.1:8000/api/v1")
SHOP = os.environ.get("SHOPCLOUD_URL", "http://127.0.0.1:8081")   # the ShopCloud the lab uses (see above)
LAB_NAME = os.environ.get("CAL_DEMO_LAB", "evaluation")
MIN_AUTH_MINUTES = float(os.environ.get("CAL_DEMO_MIN_AUTH_MINUTES", "30"))
SEEDED_ACCOUNTS = {"lab_user": "lab-user-pass", "lab_restricted": "lab-restricted-pass"}  # synthetic seed data
WRONG = "deliberately-wrong-password-for-demo"
TERMINAL = {"completed", "incomplete", "failed", "cleaned_up"}
EXTERNAL = "external"   # labs.environment of a registered target's lab
# A response whose change may still be in effect (it holds its resource lock): app/models.py.
APPLIED = frozenset({"executed", "verified", "inconclusive", "rollback_failed"})

DEMOS = {
    "d1": {"scenario": "authentication_abuse", "action": "temporary_rate_limit",
           "local_name": "demo1-authentication-abuse", "label": "authentication abuse"},
    "d2": {"scenario": "unauthorized_resource_access", "action": "suspend_test_account",
           "local_name": "demo2-unauthorized-resource-access", "label": "unauthorized resource access"},
}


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


def _parse_time(value) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# --- which lab --------------------------------------------------------------------------------------

def find_lab(session: Session) -> dict:
    rows = [l for l in session.get("/labs") if l["name"] == LAB_NAME]
    if not rows:
        raise RuntimeError(f"no lab named '{LAB_NAME}' (set CAL_DEMO_LAB)")
    return session.get(f"/labs/{rows[0]['id']}")


def is_registered(lab: dict) -> bool:
    """True for a registered target's lab, which the platform never starts or stops."""
    return lab.get("environment") == EXTERNAL


def evidence_name(demo: str, target: Optional[dict]) -> str:
    """Bundled lab: the names of demonstrations 1 and 2. Registered target: demo3-<target>-<scenario>."""
    spec = DEMOS[demo]
    if target is None:
        return spec["local_name"]
    return f"demo3-{target['name']}-{spec['scenario'].replace('_', '-')}"


def ensure_lab(session: Session) -> dict:
    """The bundled lab, started through the Lab Manager if it is down (demonstrations 1 and 2)."""
    detail = find_lab(session)
    states = {c["service"]: c["state"] for c in detail.get("containers", [])}
    healthy = (detail.get("target_health") or {}).get("healthy")
    print(f"lab {LAB_NAME}: status={detail['status']} containers={states} target_healthy={healthy}")
    required = {s: v for s, v in states.items() if s != "falco"}  # Falco is optional (FALCO_ENABLED)
    if detail["status"] != "running" or not healthy or any(v != "running" for v in required.values()):
        print("starting the lab through the Lab Manager (docker compose up --build) ...")
        session.post(f"/labs/{detail['id']}/start")
        detail = session.get(f"/labs/{detail['id']}")
        print(f"lab {LAB_NAME}: status={detail['status']} "
              f"target_healthy={(detail.get('target_health') or {}).get('healthy')}")
    return detail


# --- registered targets: pre-flight -----------------------------------------------------------------

def _same_url(a: str, b: str) -> bool:
    return a.rstrip("/").lower() == b.rstrip("/").lower()


def preflight_problems(target: dict, *, scenarios: Iterable[str], actions: Iterable[str], shop_url: str,
                       at: datetime, min_minutes: float, runs_needed: int = 1) -> list[str]:
    """Everything that stops a demonstration against this registered target (empty when ready).

    `target` is GET /targets/{id} (TargetDetail). Pure, so it is tested against the real API's output.
    """
    problems: list[str] = []
    scenarios, actions = list(scenarios), list(actions)
    if not _same_url(shop_url, target.get("base_url") or ""):
        problems.append(f"SHOPCLOUD_URL is {shop_url}, but the target is registered at {target.get('base_url')}; "
                        "the independent checks must reach the same ShopCloud as the platform")
    if not target.get("url_allowed", True):
        problems.append(f"the registered URL no longer passes the URL policy: {target.get('url_error')}")
    if target.get("status") != "verified":
        problems.append(f"the connection is not verified (status {target.get('status')}); "
                        "an admin clicks Verify connection")
    if not target.get("telemetry_verified_at"):
        problems.append("the telemetry is not verified; an admin clicks Verify telemetry")
    if target.get("health_status") not in (None, "healthy"):
        problems.append(f"the last health check says {target.get('health_status')}: "
                        f"{target.get('last_health_error') or 'no detail'} (is the tunnel up?)")
    checks = {c["capability"]: c for c in target.get("capability_checks", [])}
    for capability in [f"scenario:{s}" for s in scenarios] + [f"response:{a}" for a in actions]:
        check = checks.get(capability)
        if check is None or check.get("status") != "supported":
            reason = check.get("reason") if check else "not listed"
            problems.append(f"{capability} is not supported: {reason}")
    auth = target.get("active_authorization")
    if not auth or auth.get("status") != "active":
        problems.append("no active authorization; an admin authorizes the experiment in Target Management")
    else:
        missing = [s for s in scenarios if s not in auth.get("scenario_ids", [])]
        if missing:
            problems.append(f"the active authorization does not name {', '.join(missing)}")
        runs_left = int(auth.get("max_runs", 0)) - int(auth.get("runs_used", 0))
        if runs_left < runs_needed:
            problems.append(f"the active authorization has {runs_left} run(s) left; {runs_needed} needed")
        minutes_left = (_parse_time(auth["expires_at"]) - at).total_seconds() / 60
        if minutes_left < min_minutes:
            problems.append(f"the active authorization ends in {minutes_left:.0f} minute(s); at least "
                            f"{min_minutes:.0f} are needed to finish the response, reverify, rollback and cleanup "
                            "while it is active (authorize again for longer)")
    return problems


def applied_on_lab(responses: Iterable[dict], lab_id: str) -> list[dict]:
    """Responses on this lab that may still be in effect (they hold a resource lock)."""
    return [{k: r.get(k) for k in ("id", "action", "status", "resource_key")}
            for r in responses
            if r.get("status") in APPLIED and str((r.get("target_ref") or {}).get("lab_id")) == str(lab_id)]


def target_record(target: dict) -> dict:
    """What the evidence keeps about a registered target: no secrets, no acknowledgement text."""
    auth = target.get("active_authorization") or {}
    return {
        **{k: target.get(k) for k in ("name", "kind", "connection_method", "base_url", "status", "instance_id",
                                      "app_version", "capabilities", "criticality", "verified_at",
                                      "telemetry_verified_at", "health_status", "last_health_at")},
        "authorization": {k: auth.get(k) for k in ("id", "scenario_ids", "status", "authorized_by", "max_runs",
                                                   "runs_used", "created_at", "expires_at")} if auth else None,
        "supported_capabilities": sorted(c["capability"] for c in target.get("capability_checks", [])
                                         if c.get("status") == "supported"),
    }


def find_target(session: Session, lab: dict) -> dict:
    rows = [t for t in session.get("/targets") if str(t.get("lab_id")) == str(lab["id"])]
    if not rows:
        raise RuntimeError(f"lab '{lab['name']}' is external but no registered target owns it")
    return rows[0]


def ensure_target(session: Session, lab: dict, demos: Iterable[str], runs_needed: int = 1) -> dict:
    """Pre-flight for a registered target. Sends one GET /health to it (directly and through the
    platform), nothing else. Raises with every problem found."""
    demos = list(demos)
    shop_health = None
    try:
        shop_health = httpx.get(f"{SHOP}/health", timeout=10).status_code
    except httpx.HTTPError as exc:
        print(f"{SHOP}/health: {type(exc).__name__} (is the tunnel up?)")
    row = find_target(session, lab)
    session.post(f"/targets/{row['id']}/health")   # operator; one GET /health through the platform's guard
    target = session.get(f"/targets/{row['id']}")
    problems = preflight_problems(
        target, scenarios=[DEMOS[d]["scenario"] for d in demos], actions=[DEMOS[d]["action"] for d in demos],
        shop_url=SHOP, at=datetime.now(timezone.utc), min_minutes=MIN_AUTH_MINUTES, runs_needed=runs_needed)
    if shop_health != 200:
        problems.append(f"{SHOP}/health answered {shop_health}; start or repair the tunnel")
    applied = applied_on_lab(session.get("/responses", params={"limit": 1000}), lab["id"])
    if applied:
        problems.append(f"responses still applied on this lab (clean up or roll back first): {applied}")
    auth = target.get("active_authorization") or {}
    print(f"target {target['name']}: {target.get('base_url')} status={target.get('status')} "
          f"instance={target.get('instance_id')} version={target.get('app_version')} "
          f"health={target.get('health_status')} authorization={auth.get('status')} "
          f"runs={auth.get('runs_used')}/{auth.get('max_runs')} expires={auth.get('expires_at')}")
    if problems:
        raise RuntimeError("not ready for the demonstration:\n  - " + "\n  - ".join(problems))
    print("pre-flight passed")
    return target


def require_active_authorization(session: Session, target: dict, scenario: str, step: str) -> None:
    """Reverify and rollback need the authorization; stop with instructions if it has ended."""
    current = session.get(f"/targets/{target['id']}")
    auth = current.get("active_authorization") or {}
    if auth.get("status") != "active" or scenario not in auth.get("scenario_ids", []):
        raise RuntimeError(f"the authorization for {scenario} is no longer active, so '{step}' would be refused. "
                           "An admin authorizes the scenario again; then finish the step from the Response panel")


# --- the workflow -----------------------------------------------------------------------------------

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
                                                       if e.get("username")}),
                   # Recorded as observed; never asserted (it depends on how the target's host routes traffic).
                   "alert_evidence_source_ips_observed": sorted({e.get("source_ip") for e in alert_detail["events"]
                                                                 if e.get("source_ip")})},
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
    print(f"response {plan['actions'][0]['id']}: {plan['actions'][0]['status']}")
    return plan


def reverify(operator: Session, target: Optional[dict], scenario: str, response_id: str) -> Optional[dict]:
    """Registered target only: run the verification a second time while the authorization is active."""
    if target is None:
        return None
    require_active_authorization(operator, target, scenario, "reverify")
    result = operator.post(f"/responses/{response_id}/reverify")
    print(f"reverify: {result['status']} passed={(result.get('verification_result') or {}).get('passed')}")
    if result["status"] != "verified":
        raise RuntimeError(f"the second verification did not pass: {result.get('verification_result')}")
    return {k: result.get(k) for k in ("status", "verified_at", "verification_result")}


def final_state(operator: Session, lab: dict, response_id: str) -> dict:
    """After cleanup: the response is undone and nothing is left applied on the lab."""
    response = operator.get(f"/responses/{response_id}")
    applied = applied_on_lab(operator.get("/responses", params={"limit": 1000}), lab["id"])
    state = {"response_status": response["status"], "rollback_result": response.get("rollback_result"),
             "responses_still_applied_on_lab": applied}
    if response["status"] not in ("reverted", "rolled_back") or applied:
        raise RuntimeError(f"the response is not undone: {state}")
    return state


def audit_trail(session: Session, response_id: str) -> list:
    rows = session.get("/audit", params={"object_type": "response_action", "object_id": response_id})
    return [{k: r.get(k) for k in ("timestamp", "actor", "action", "detail")} for r in reversed(rows)]


def shop_login(username: str, password: str) -> dict:
    response = httpx.post(f"{SHOP}/api/login", json={"username": username, "password": password}, timeout=10)
    return {"status": response.status_code, "body": {k: v for k, v in response.json().items() if k != "token"}}


def run_record(run: dict) -> dict:
    return {k: run.get(k) for k in ("id", "scenario_id", "scenario_version", "status", "started_at", "finished_at",
                                    "summary", "error")}


def prepare(operator: Session, demo: str) -> tuple[dict, Optional[dict], dict]:
    """The lab, the registered target (None for the bundled lab) and the evidence header."""
    lab = find_lab(operator)
    if is_registered(lab):
        target = ensure_target(operator, lab, [demo])
        header = {"lab": lab["name"], "target": f"registered target '{target['name']}' ({SHOP})",
                  "registered_target": target_record(target)}
        return lab, target, header
    lab = ensure_lab(operator)
    return lab, None, {"lab": lab["name"], "target": f"bundled lab ShopCloud ({SHOP})"}


def demo1(operator: Session, approver: Session) -> dict:
    lab, target, header = prepare(operator, "d1")
    started = now()
    run = run_scenario(operator, lab["id"], "authentication_abuse")
    bundle = incident_bundle(operator, run["id"])
    incident_id = bundle["incident"]["id"]
    flow = request_plan(operator, incident_id, "temporary_rate_limit")
    plan = approve(approver, flow["plan_submitted"]["id"], "Demo 1: approved rate limit for the brute-force incident")
    action = plan["actions"][0]
    response = operator.get(f"/responses/{action['id']}")
    second_verification = reverify(operator, target, "authentication_abuse", action["id"])
    incident_after = operator.get(f"/incidents/{incident_id}")
    cleanup = operator.post(f"/runs/{run['id']}/cleanup")
    after_cleanup = operator.get(f"/responses/{action['id']}")
    evidence = {
        "demonstration": f"{'registered target' if target else 'local'} authentication abuse",
        "executed_at": started, **header,
        "users": {"requester": operator.username, "approver": approver.username},
        "run": run_record(run), **bundle, **flow, "plan_approved": plan, "response": response,
        "risk_after_response": {k: incident_after.get(k) for k in ("risk_score", "risk_level", "risk_explanation")},
        "cleanup": {"run_status": cleanup.get("status"), "response_status_after": after_cleanup["status"],
                    "rollback_result": after_cleanup.get("rollback_result")},
        "audit": audit_trail(operator, action["id"]),
    }
    if target is not None:
        evidence["second_verification"] = second_verification
        evidence["final_state"] = final_state(operator, lab, action["id"])
        evidence["independent_checks"] = {"wrong_login_after_cleanup": shop_login("lab_user", WRONG)}
    return evidence


def demo2(operator: Session, approver: Session) -> dict:
    lab, target, header = prepare(operator, "d2")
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
    token = None
    wrong_while_suspended = shop_login(account, WRONG)
    second_verification = reverify(operator, target, "unauthorized_resource_access", action["id"])
    if target is not None:
        require_active_authorization(operator, target, "unauthorized_resource_access", "rollback")
    rollback = approver.post(f"/responses/{action['id']}/rollback", {"reason": "Demo 2: roll back the suspension"})
    print(f"rollback: {rollback['status']}")
    wrong_after_rollback = shop_login(account, WRONG)
    incident_after = operator.get(f"/incidents/{incident_id}")
    cleanup = operator.post(f"/runs/{run['id']}/cleanup")
    after_cleanup = operator.get(f"/responses/{action['id']}")
    evidence = {
        "demonstration": f"{'registered target' if target else 'local'} unauthorized resource access",
        "executed_at": started, **header,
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
    if target is not None:
        evidence["second_verification"] = second_verification
        evidence["final_state"] = final_state(operator, lab, action["id"])
    return evidence


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("step", choices=("lab", "d1", "d2"))
    parser.add_argument("--out-dir", type=Path, default=ROOT / "docs" / "demos" / "evidence")
    args = parser.parse_args()
    c = creds()
    operator = Session(c["DEMO_OPERATOR"], c["DEMO_OPERATOR_PASSWORD"])
    if args.step == "lab":
        lab = find_lab(operator)
        if is_registered(lab):
            ensure_target(operator, lab, ["d1", "d2"], runs_needed=2)
        else:
            ensure_lab(operator)
        return
    approver = Session(c["DEMO_APPROVER"], c["DEMO_APPROVER_PASSWORD"])
    evidence = demo1(operator, approver) if args.step == "d1" else demo2(operator, approver)
    target = evidence.get("registered_target")
    name = evidence_name(args.step, target)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    path = args.out_dir / f"{name}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json"
    path.write_text(json.dumps(evidence, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"evidence written: {path}")
    print(f"check it before committing: python tools/check_evidence.py {path}")


if __name__ == "__main__":
    main()
