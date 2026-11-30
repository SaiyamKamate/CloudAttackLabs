"""The connector layer: registration forms, plain HTTP targets, and capabilities from verified facts."""
import sys
import uuid
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.connectors.capabilities import evaluate, find
from app.connectors.registry import CONNECTORS, CONNECTION_METHODS, get_connector
from app.config import get_settings
from app.errors import ApiError
from app.models import AuditLog, Target, TargetAuthorization, TargetCapability, TelemetrySourceRecord
from app.scenario_engine.router import get_scenario_engine
from app.targets.integration_client import IntegrationClient
from app.targets.router import get_client_factory
from app.targets.service import TargetService, make_rechecker, pinned_of

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "shopcloud"))
from shop import integration as shop_integration  # noqa: E402
from shop.main import create_app as create_shop  # noqa: E402

API = "/api/v1"
KEY = "integration-key-for-tests-0123456789abcdef"
TOKEN = "control-token-for-tests"
URL = "http://127.0.0.1:8090"


def plain_web_app(status: int = 200) -> FastAPI:
    app = FastAPI()

    @app.get("/healthz")
    def healthz():
        from fastapi.responses import JSONResponse
        return JSONResponse({"ok": status == 200}, status_code=status)

    return app


@pytest.fixture
def backends():
    """Where each registered target's requests go: target name -> ASGI test client."""
    return {}


@pytest.fixture
def api(client, app, backends, tmp_path):
    backends["shop-demo"] = TestClient(
        create_shop(db_path=str(tmp_path / "shop.db"), lab_token=TOKEN, integration_key=KEY, instance_id="shop-1"),
        client=("172.23.0.1", 40000),
    )

    def factory(target, settings):
        return IntegrationClient(
            pinned_of(target), target.integration_key or "", recheck=make_rechecker(settings),
            http=backends[target.name],
        )

    app.dependency_overrides[get_client_factory] = lambda: factory
    return client


def register_http(api, backends, name="web-app", status=200, **overrides):
    backends[name] = TestClient(plain_web_app(status))
    body = {"name": name, "kind": "http", "base_url": URL, "config": {"health_path": "/healthz"}}
    body.update(overrides)
    return api.post(f"{API}/targets", json=body)


def capability_map(detail):
    return {c["capability"]: (c["status"], c["reason"]) for c in detail["capability_checks"]}


# --- the catalogue -------------------------------------------------------------------
def test_connectors_and_planned_methods_are_listed(api):
    body = api.get(f"{API}/targets/connectors").json()
    methods = {m["id"]: m for m in body["connection_methods"]}
    assert {"agent", "http", "docker", "log_source", "aws", "kubernetes"} <= set(methods)
    assert methods["agent"]["available"] and methods["http"]["available"]
    for planned in ("aws", "kubernetes", "log_source", "docker"):
        assert methods[planned]["available"] is False
    forms = {c["kind"]: c for c in body["connectors"]}
    assert [f["name"] for f in forms["shopcloud"]["secret_fields"]] == ["integration_key", "control_token"]
    assert all(f["kind"] == "secret" for f in forms["shopcloud"]["secret_fields"])
    assert forms["http"]["secret_fields"] == [] and forms["http"]["runs_scenarios"] is False


def test_every_available_method_has_a_connector():
    for method in CONNECTION_METHODS:
        if method.available:
            assert method.kinds and all(kind in CONNECTORS for kind in method.kinds)
        else:
            assert not method.kinds


# --- a plain HTTP target ---------------------------------------------------------------
def test_http_target_registers_verifies_and_reports_what_it_cannot_do(api, backends, db):
    response = register_http(api, backends)
    assert response.status_code == 201, response.text
    target = response.json()
    assert target["kind"] == "http" and target["connection_method"] == "http"
    assert target["config"] == {"health_path": "/healthz"}
    assert target["telemetry_sources"] == []

    verified = api.post(f"{API}/targets/{target['id']}/verify")
    assert verified.status_code == 200, verified.text
    caps = capability_map(verified.json())
    assert caps["connection"][0] == "supported"
    assert caps["telemetry"][0] == "unsupported" and "no access to the application's logs" in caps["telemetry"][1]
    assert caps["scenario:authentication_abuse"][0] == "unsupported"
    assert caps["scenario:unauthorized_resource_access"][0] == "unsupported"
    assert caps["response:temporary_rate_limit"][0] == "unsupported"
    assert verified.json()["health_status"] == "healthy"

    telemetry = api.post(f"{API}/targets/{target['id']}/verify-telemetry")
    assert telemetry.status_code == 409 and telemetry.json()["error"] == "telemetry_not_supported"
    authorize = api.post(f"{API}/targets/{target['id']}/authorizations",
                         json={"scenario_ids": ["authentication_abuse"], "acknowledgement": True})
    assert authorize.status_code == 409 and authorize.json()["error"] == "scenarios_not_supported"

    stored = {row.capability: row.status for row in db.scalars(select(TargetCapability))}
    assert stored["connection"] == "supported" and stored["telemetry"] == "unsupported"


def test_http_target_cannot_be_run_against(api, backends):
    target = register_http(api, backends).json()
    api.post(f"{API}/targets/{target['id']}/verify")
    response = api.post(f"{API}/labs/{target['lab_id']}/runs", json={"scenario_id": "authentication_abuse"})
    assert response.status_code == 409


def test_http_verify_fails_when_the_health_path_does_not_answer_2xx(api, backends, db):
    target = register_http(api, backends, status=503).json()
    response = api.post(f"{API}/targets/{target['id']}/verify")
    assert response.status_code == 502 and "did not answer 2xx" in response.json()["detail"]
    detail = api.get(f"{API}/targets/{target['id']}").json()
    assert detail["status"] == "registered" and detail["health_status"] == "unreachable"
    assert capability_map(detail)["connection"][0] == "unverified"


@pytest.mark.parametrize("path", ["healthz", "/../admin", "/a?b=1", "http://evil/", "/a#b"])
def test_http_health_path_must_be_a_plain_path(api, backends, path):
    response = register_http(api, backends, config={"health_path": path})
    assert response.status_code == 422 and response.json()["error"] == "invalid_config"


def test_http_target_takes_no_secrets_and_no_unknown_settings(api, backends):
    assert register_http(api, backends, secrets={"token": "x" * 20}).json()["error"] == "invalid_secrets"
    assert register_http(api, backends, name="web-b", config={"shell": "rm -rf"}).json()["error"] == "invalid_config"


def test_http_target_url_still_goes_through_the_url_policy(api, backends):
    response = register_http(api, backends, base_url="http://169.254.169.254:8090")
    assert response.status_code == 422 and response.json()["error"] == "url_refused"


def test_health_check_is_audited_only_when_it_changes(api, backends, db):
    target = register_http(api, backends).json()
    for _ in range(3):
        assert api.post(f"{API}/targets/{target['id']}/health").json()["health_status"] == "healthy"
    backends["web-app"] = TestClient(plain_web_app(500))
    assert api.post(f"{API}/targets/{target['id']}/health").json()["health_status"] == "unreachable"
    changes = list(db.scalars(select(AuditLog).where(AuditLog.action == "target.health_changed")))
    assert [row.detail["to"] for row in changes] == ["healthy", "unreachable"]


# --- ShopCloud through the connector ---------------------------------------------------
def register_shop(api, **overrides):
    body = {"name": "shop-demo", "kind": "shopcloud", "base_url": URL,
            "secrets": {"integration_key": KEY, "control_token": TOKEN}}
    body.update(overrides)
    return api.post(f"{API}/targets", json=body)


def test_shopcloud_capabilities_follow_each_verification_step(api, db):
    target = register_shop(api).json()
    caps = capability_map(target)
    assert caps["connection"][0] == "unverified"
    assert caps["scenario:authentication_abuse"][0] == "unverified"
    assert [s["kind"] for s in target["telemetry_sources"]] == ["shopcloud_feed"]

    caps = capability_map(api.post(f"{API}/targets/{target['id']}/verify").json())
    assert caps["connection"][0] == "supported"
    assert caps["telemetry"][0] == "unverified"
    assert caps["scenario:authentication_abuse"] == ("unverified", "verify the telemetry first: without it nothing is detected")

    detail = api.post(f"{API}/targets/{target['id']}/verify-telemetry").json()
    caps = capability_map(detail)
    assert caps["telemetry"][0] == "supported"
    assert caps["scenario:authentication_abuse"][0] == "supported"
    assert caps["scenario:unauthorized_resource_access"][0] == "supported"  # ShopCloud offers protected_resource
    assert caps["response:temporary_rate_limit"][0] == "supported"
    assert detail["telemetry_sources"][0]["status"] == "verified"
    assert db.scalars(select(TelemetrySourceRecord)).one().last_success_at is not None


def test_a_scenario_the_target_lacks_a_feature_for_cannot_be_authorized(api, monkeypatch):
    monkeypatch.setattr(shop_integration, "CAPABILITIES", ["login_endpoint", "rate_limit_control", "telemetry_feed_v1"])
    target = register_shop(api).json()
    api.post(f"{API}/targets/{target['id']}/verify")
    detail = api.post(f"{API}/targets/{target['id']}/verify-telemetry").json()
    caps = capability_map(detail)
    assert caps["scenario:unauthorized_resource_access"] == ("unsupported", "the target does not offer: protected_resource")
    response = api.post(f"{API}/targets/{target['id']}/authorizations",
                        json={"scenario_ids": ["unauthorized_resource_access"], "acknowledgement": True})
    assert response.status_code == 422 and response.json()["error"] == "capability_missing"
    assert "protected_resource" in response.json()["detail"]
    ok = api.post(f"{API}/targets/{target['id']}/authorizations",
                  json={"scenario_ids": ["authentication_abuse"], "acknowledgement": True})
    assert ok.status_code == 201


def test_authorization_is_recorded_under_the_logged_in_user(api):
    target = register_shop(api).json()
    api.post(f"{API}/targets/{target['id']}/verify")
    api.post(f"{API}/targets/{target['id']}/verify-telemetry")
    row = api.post(f"{API}/targets/{target['id']}/authorizations",
                   json={"scenario_ids": ["authentication_abuse"], "acknowledgement": True,
                         "authorized_by": "someone-else"}).json()
    assert row["authorized_by"] == "test-admin"


def verified_shop(api):
    target = register_shop(api).json()
    assert api.post(f"{API}/targets/{target['id']}/verify").status_code == 200
    assert api.post(f"{API}/targets/{target['id']}/verify-telemetry").status_code == 200
    return target


def authorization_count(db):
    db.expire_all()
    return len(db.scalars(select(TargetAuthorization)).all())


def test_a_service_without_the_scenario_catalogue_cannot_skip_the_capability_check(api, db):
    # The service used to skip the capability check when it had no scenario catalogue.
    target = verified_shop(api)
    service = TargetService(db, get_settings(), scenario_kinds={"authentication_abuse": "shopcloud"})
    assert service.scenarios == []
    with pytest.raises(ApiError) as refused:
        service.authorize(
            uuid.UUID(target["id"]), scenario_ids=["authentication_abuse"], duration_minutes=30,
            authorized_by="test-admin", acknowledgement=True, max_runs=1,
        )
    assert refused.value.status_code == 422 and refused.value.error == "capability_missing"
    assert "authentication_abuse: not evaluated" in refused.value.detail
    assert authorization_count(db) == 0


def test_an_empty_scenario_list_is_refused(api, db):
    target = verified_shop(api)
    response = api.post(f"{API}/targets/{target['id']}/authorizations",
                        json={"scenario_ids": [], "acknowledgement": True})
    assert response.status_code == 422 and response.json()["error"] == "validation_error"
    service = TargetService(db, get_settings(), scenarios=get_scenario_engine().list())
    with pytest.raises(ApiError) as refused:  # the service refuses it too, not only the request schema
        service.authorize(
            uuid.UUID(target["id"]), scenario_ids=[], duration_minutes=30,
            authorized_by="test-admin", acknowledgement=True, max_runs=1,
        )
    assert refused.value.error == "scenario_not_allowed"
    assert authorization_count(db) == 0


def test_an_empty_scenario_catalogue_authorizes_nothing(api, app, db):
    target = verified_shop(api)

    class EmptyEngine:
        def list(self):
            return []

    app.dependency_overrides[get_scenario_engine] = lambda: EmptyEngine()
    response = api.post(f"{API}/targets/{target['id']}/authorizations",
                        json={"scenario_ids": ["authentication_abuse"], "acknowledgement": True})
    assert response.status_code == 422 and response.json()["error"] == "scenario_not_allowed"
    assert authorization_count(db) == 0


def test_shopcloud_needs_both_secrets(api):
    response = register_shop(api, secrets={"integration_key": KEY})
    assert response.status_code == 422 and response.json()["error"] == "invalid_secrets"
    response = register_shop(api, secrets={"integration_key": KEY, "control_token": TOKEN, "extra": "x"})
    assert response.json()["error"] == "invalid_secrets"


def test_criticality_is_checked(api):
    assert register_shop(api, criticality="extreme").json()["error"] == "invalid_criticality"
    assert register_shop(api, criticality="high").json()["criticality"] == "high"


# --- the evaluation itself -------------------------------------------------------------
def test_evaluate_without_a_connector():
    target = Target(name="x", kind="mainframe", status="verified")
    (only,) = evaluate(target, None, [])
    assert (only.capability, only.status) == ("connection", "unsupported")


def test_evaluate_a_disabled_target():
    scenarios = get_scenario_engine().list()
    target = Target(name="x", kind="shopcloud", status="disabled", capabilities=["login_endpoint"])
    checks = evaluate(target, get_connector("shopcloud"), scenarios)
    assert find(checks, "connection").status == "unsupported"
    assert not find(checks, "scenario:authentication_abuse").supported
