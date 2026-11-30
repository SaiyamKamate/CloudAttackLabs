"""Phase 2: the risk engine (app/risk/): the model file, assess(), history and the API.

No Docker. Incidents come from the real detection engine over the in-memory
database (helpers from test_incidents_and_reports).
"""
import itertools
import sys
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.detection.engine import DetectionEngine  # noqa: E402
from app.incidents.risk import compute_risk, refresh_risk  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import AuditLog, Incident, IncidentRiskAssessment, Lab, Target  # noqa: E402
from app.response_manager.revert import mark_reverted  # noqa: E402
from app.risk.assess import Snapshot, assess  # noqa: E402
from app.risk.model import DEFAULT_MODEL_FILE, RiskModelError, get_risk_model, load_model  # noqa: E402
from app.risk.service import RiskEngine  # noqa: E402

import test_incidents_and_reports as inc  # noqa: E402
from app.lab_manager.router import get_adapter  # noqa: E402
from conftest import FakeAdapter, as_user  # noqa: E402

API = "/api/v1"
MODEL = load_model(DEFAULT_MODEL_FILE)


def snap(**overrides) -> Snapshot:
    values = dict(severities=("medium",), event_counts=(20,), threshold=10, criticality="medium",
                  criticality_source="the bundled lab")
    values.update(overrides)
    return Snapshot(**values)


def incident_from_detection(db, events=20, lab=None):
    run = inc.make_run(db, lab or inc.make_lab(db))
    inc.add_events(db, run, events)
    alert = DetectionEngine(inc.RULES_DIR).run_for_run(db, run, inc.AUTH)[0]
    return db.get(Incident, alert.incident_id)


def history(db, incident):
    db.expire_all()
    return list(db.scalars(
        select(IncidentRiskAssessment).where(IncidentRiskAssessment.incident_id == incident.id)
        .order_by(IncidentRiskAssessment.assessed_at, IncidentRiskAssessment.id)
    ))


# --- the model file ---------------------------------------------------------------------
def test_the_shipped_model_is_valid():
    assert MODEL.version == "2.0"
    assert [(level.name, level.min_score) for level in MODEL.levels] == [
        ("low", 0), ("medium", 25), ("high", 50), ("critical", 75)]
    assert MODEL.factors.asset_criticality.bundled_lab == "medium"


@pytest.mark.parametrize("score, level", [(0, "low"), (24, "low"), (25, "medium"), (49, "medium"),
                                          (50, "high"), (74, "high"), (75, "critical"), (100, "critical")])
def test_level_boundaries(score, level):
    assert MODEL.level_for(score) == level


BROKEN = {
    "unknown key": ("version: '1'\nextra: 1\n", "extra"),
    "levels out of order": (None, "strictly increase"),
    "first level not at 0": (None, "start at min_score 0"),
    "a severity missing": (None, "exactly these severities"),
    "not a mapping": ("- a\n- b\n", "must be a mapping"),
    "not YAML": ("version: [\n", "not valid YAML"),
    "source in the file": (None, "'source' is set by the backend"),
}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_an_invalid_model_is_refused_with_the_reason(tmp_path, case):
    text, expected = BROKEN[case]
    if text is None:
        text = DEFAULT_MODEL_FILE.read_text(encoding="utf-8")
        if case == "levels out of order":
            text = text.replace("{name: high, min_score: 50}", "{name: high, min_score: 20}")
        elif case == "first level not at 0":
            text = text.replace("{name: low, min_score: 0}", "{name: low, min_score: 5}")
        elif case == "a severity missing":
            text = text.replace("info: 10, ", "")
        elif case == "source in the file":
            text += "source: elsewhere\n"
    path = tmp_path / "model.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(RiskModelError) as error:
        load_model(path)
    assert expected in str(error.value) and str(path) in str(error.value)


def test_risk_model_file_overrides_the_default(tmp_path, monkeypatch):
    path = tmp_path / "custom.yaml"
    path.write_text(DEFAULT_MODEL_FILE.read_text(encoding="utf-8").replace('version: "2.0"', 'version: "9.1-local"'),
                    encoding="utf-8")
    monkeypatch.setenv("RISK_MODEL_FILE", str(path))
    get_risk_model.cache_clear()
    try:
        assert get_risk_model().version == "9.1-local"
    finally:
        get_risk_model.cache_clear()


def test_the_backend_refuses_to_start_with_an_invalid_model(tmp_path, monkeypatch):
    path = tmp_path / "bad.yaml"
    path.write_text("version: '1'\n", encoding="utf-8")
    monkeypatch.setenv("RISK_MODEL_FILE", str(path))
    get_risk_model.cache_clear()
    app = create_app()
    app.dependency_overrides[get_adapter] = lambda: FakeAdapter()  # no Docker
    try:
        with pytest.raises(RiskModelError):
            with TestClient(app):
                pass
    finally:
        get_risk_model.cache_clear()


# --- assess() ------------------------------------------------------------------------------
GRID = list(itertools.product(
    [(), ("info",), ("high",), ("medium", "low"), ("critical", "high", "medium", "low")],
    [None, 1, 10],
    [None, "temporary_rate_limit"],
    [None, ("stop_container", "lab.reset")],
))


@pytest.mark.parametrize("severities, threshold, verified, reverted", GRID)
def test_the_default_model_gives_the_same_score_as_the_previous_heuristic(severities, threshold, verified, reverted):
    counts = tuple(12 + 3 * i for i in range(len(severities)))
    old = compute_risk(severities=list(severities), event_counts=list(counts), threshold=threshold,
                       verified_response=verified, reverted_response=reverted)
    new = assess(snap(severities=severities, event_counts=counts, threshold=threshold,
                      verified_response=verified, reverted_response=reverted), MODEL)
    assert new.score == old.score
    # Every line the previous explanation had is still there, word for word.
    new_lines = new.explanation.splitlines()
    for line in old.explanation.splitlines():
        assert line in new_lines, line


def test_the_score_is_the_sum_of_the_listed_points():
    result = assess(snap(severities=("critical", "high", "high"), event_counts=(40, 40, 40), criticality="critical",
                         events_after_open=3), MODEL)
    assert result.total == sum(f.points for f in result.factors) == 80 + 20 + 10 + 20 + 10
    assert result.score == 100 and result.level == "critical"
    assert "The sum is 140; the score is limited to the range 0-100." in result.explanation
    lines = [line for line in result.explanation.splitlines() if line[:1] in "+-"]
    assert [int(line.split(":")[0]) for line in lines] == [f.points for f in result.factors]


def test_every_factor_states_its_input_and_reason():
    result = assess(snap(), MODEL)
    assert [f.key for f in result.factors] == [
        "severity", "volume", "correlated_alerts", "asset_criticality", "ongoing_activity"]
    assert [f.value for f in result.factors] == ["medium", 10, 0, "medium", 0]
    assert all(f.reason for f in result.factors)
    assert result.explanation.splitlines()[:2] == ["Risk score: 60 out of 100.", "Level: high."]
    assert "Risk model version 2.0." in result.explanation
    assert "does not predict financial loss" in result.explanation


@pytest.mark.parametrize("criticality, points, score, level", [
    ("low", -5, 55, "high"), ("medium", 0, 60, "high"), ("high", 10, 70, "high"), ("critical", 20, 80, "critical")])
def test_asset_criticality(criticality, points, score, level):
    result = assess(snap(criticality=criticality, criticality_source="target 'shop'"), MODEL)
    factor = next(f for f in result.factors if f.key == "asset_criticality")
    assert factor.points == points and factor.value == criticality
    assert f"the asset criticality of target 'shop' is {criticality}" in factor.reason
    assert (result.score, result.level) == (score, level)


def test_ongoing_activity_counts_only_evidence_after_the_incident_opened():
    quiet = assess(snap(events_after_open=0), MODEL)
    busy = assess(snap(events_after_open=4), MODEL)
    assert busy.score - quiet.score == 10
    assert "4 event(s) arrived after the incident was opened, within the last 15 minutes" in busy.explanation


def test_assess_is_deterministic():
    assert assess(snap(events_after_open=2), MODEL) == assess(snap(events_after_open=2), MODEL)


# --- history and triggers --------------------------------------------------------------------
def test_a_new_incident_gets_its_first_assessment(db, adapter):
    incident = incident_from_detection(db)
    assert (incident.risk_score, incident.risk_level) == (60, "high")
    rows = history(db, incident)
    assert len(rows) == 1
    row = rows[0]
    assert (row.trigger, row.actor, row.score, row.level, row.previous_score, row.model_version) == (
        "new_alert", "system", 60, "high", None, "2.0")
    assert [f["key"] for f in row.factors] == [
        "severity", "volume", "correlated_alerts", "asset_criticality", "ongoing_activity"]
    assert row.explanation == incident.risk_explanation


def test_an_unchanged_automatic_assessment_adds_no_row_but_a_manual_one_does(db, adapter):
    incident = incident_from_detection(db)
    refresh_risk(db, incident, 10)  # trigger new_alert, nothing changed
    db.commit()
    assert len(history(db, incident)) == 1
    RiskEngine(db).reassess(incident, trigger="manual", actor="olivia")
    db.commit()
    rows = history(db, incident)
    assert [(r.trigger, r.actor, r.previous_score) for r in rows] == [("new_alert", "system", None), ("manual", "olivia", 60)]


def test_verified_and_reverted_responses_are_in_the_history(client, db, adapter):
    adapter.start()
    incident = incident_from_detection(db)
    response = client.post(f"{API}/incidents/{incident.id}/responses").json()
    client.post(f"{API}/responses/{response['id']}/approve")
    mark_reverted(db, lab_id=incident.lab_id, trigger="cleanup:manual", actor="cleaner")
    db.commit()
    rows = history(db, incident)
    assert [(r.trigger, r.actor, r.score, r.level, r.previous_score) for r in rows] == [
        ("new_alert", "system", 60, "high", None),
        ("response_verified", "test-admin", 40, "medium", 60),
        ("response_reverted", "cleaner", 60, "high", 40),
    ]
    assert "reverted by cleanup:manual" in rows[-1].explanation


def test_a_registered_targets_criticality_is_used(db, adapter):
    lab = Lab(name="shop (external)", target="shop", environment="external", status="running")
    db.add(lab)
    db.flush()
    db.add(Target(name="shop", kind="shopcloud", base_url="http://127.0.0.1:8090", resolved_ip="127.0.0.1",
                  port=8090, status="verified", lab_id=lab.id, criticality="critical"))
    db.flush()
    incident = incident_from_detection(db, lab=lab)
    assert (incident.risk_score, incident.risk_level) == (80, "critical")
    assert "+20: the asset criticality of target 'shop' is critical." in incident.risk_explanation


def test_evidence_after_the_incident_opened_raises_the_score_while_it_is_recent(db, adapter):
    incident = incident_from_detection(db)
    run = db.get(inc.ScenarioRun, incident.run_id)
    late = inc.add_events(db, run, 1, offset=0)[0]
    late.timestamp = inc.now() + timedelta(seconds=5)  # after the incident was opened
    incident.alerts[0].events.append(late)
    db.flush()
    engine = RiskEngine(db)
    result, _ = engine.reassess(incident, trigger="manual", actor="olivia")
    assert result.score == 70
    later = RiskEngine(db, clock=lambda: inc.now() + timedelta(minutes=30))
    result, _ = later.reassess(incident, trigger="manual", actor="olivia")
    assert result.score == 60  # outside the 15-minute window: no longer ongoing


# --- API --------------------------------------------------------------------------------------
def test_incident_risk_endpoint_returns_the_trend(client, db, adapter):
    incident = incident_from_detection(db)
    body = client.get(f"{API}/incidents/{incident.id}/risk").json()
    assert (body["score"], body["level"], body["model_version"]) == (60, "high", "2.0")
    assert [row["trigger"] for row in body["history"]] == ["new_alert"]
    assert body["history"][0]["factors"][0] == {
        "key": "severity", "points": 40, "value": "medium", "reason": "the highest alert severity is medium"}
    listed = client.get(f"{API}/incidents").json()[0]
    assert (listed["risk_score"], listed["risk_level"]) == (60, "high")
    assert client.get(f"{API}/incidents/{uuid.uuid4()}/risk").status_code == 404


def test_reassess_needs_the_operator_role_and_is_audited(client, app, db, adapter):
    incident = incident_from_detection(db)
    as_user(app, role="viewer", username="vera")
    assert client.post(f"{API}/incidents/{incident.id}/risk/reassess").status_code == 403
    as_user(app, role="operator", username="otto")
    body = client.post(f"{API}/incidents/{incident.id}/risk/reassess").json()
    assert [(r["trigger"], r["actor"]) for r in body["history"]] == [("new_alert", "system"), ("manual", "otto")]
    db.expire_all()
    row = db.scalars(select(AuditLog).where(AuditLog.action == "incident.risk_reassessed")).one()
    assert row.actor == "otto" and row.detail == {"score_before": 60, "score": 60, "level": "high", "model_version": "2.0"}


def test_an_incident_without_alerts_cannot_be_reassessed(client, db):
    incident = Incident(title="empty", lab_id=inc.make_lab(db).id)
    db.add(incident)
    db.commit()
    response = client.post(f"{API}/incidents/{incident.id}/risk/reassess")
    assert response.status_code == 409 and response.json()["error"] == "nothing_to_assess"


def test_model_and_summary_endpoints(client, db, adapter):
    current = incident_from_detection(db)
    legacy = Incident(title="old", lab_id=inc.make_lab(db).id, risk_score=30, risk_level="medium")
    db.add_all([legacy, Incident(title="unscored", lab_id=legacy.lab_id)])
    db.flush()
    db.add(IncidentRiskAssessment(incident_id=legacy.id, trigger="migrated", actor="migration", score=30,
                                  level="medium", model_version="legacy", factors=[], explanation="old"))
    db.commit()
    model = client.get(f"{API}/risk/model").json()
    assert model["version"] == "2.0" and model["source"].startswith("built-in")
    assert model["factors"]["verified_response"] == {"points": 20}
    summary = client.get(f"{API}/risk/summary").json()
    # The legacy incident has no alerts, so it cannot be reassessed and does not count as "older".
    assert summary == {"model_version": "2.0", "open_incidents": 3, "unscored": 1, "assessed_with_older_model": 0,
                       "by_level": {"low": 0, "medium": 1, "high": 1, "critical": 0}}
    # An incident with alerts last assessed with another version does count, until it is reassessed.
    db.add(IncidentRiskAssessment(incident_id=current.id, trigger="manual", actor="x", score=60, level="high",
                                  model_version="1.9", factors=[], explanation="older",
                                  assessed_at=inc.now()))  # after the new_alert row, before the reassessment
    db.commit()
    assert client.get(f"{API}/risk/summary").json()["assessed_with_older_model"] == 1
    client.post(f"{API}/risk/reassess")
    assert client.get(f"{API}/risk/summary").json()["assessed_with_older_model"] == 0


def test_reassessing_open_incidents_needs_admin_and_skips_closed_ones(client, app, db, adapter):
    first = incident_from_detection(db)
    second = incident_from_detection(db)
    second.status = "closed"
    db.commit()
    as_user(app, role="operator", username="otto")
    assert client.post(f"{API}/risk/reassess").status_code == 403
    as_user(app, role="admin", username="ada")
    body = client.post(f"{API}/risk/reassess").json()
    assert body == {"model_version": "2.0", "reassessed": [{"id": str(first.id), "score": 60, "level": "high"}]}
    assert [r.trigger for r in history(db, first)] == ["new_alert", "model_changed"]
    assert [r.trigger for r in history(db, second)] == ["new_alert"]
    audit_row = db.scalars(select(AuditLog).where(AuditLog.action == "risk.reassessed_open")).one()
    assert audit_row.actor == "ada" and audit_row.detail == {"model_version": "2.0", "incidents": 1}
