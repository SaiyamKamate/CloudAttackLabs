# CloudAttackLab backend API (v1)

The React dashboard talks to the backend only through these endpoints, all through `frontend/src/api.js`. This page was checked against the backend's OpenAPI description (`GET /openapi.json`) and the code on 30 November 2026: it lists every route the backend has, and nothing else.

- Base URL: `http://127.0.0.1:8000/api/v1`. The dashboard calls the same paths on its own origin (`http://127.0.0.1:5173/api/v1/...`) and nginx forwards them.
- Bodies are JSON. Times are UTC, ISO 8601.
- IDs are UUIDs, except `scenario_id` and `rule_id`, which are names like `authentication_abuse`.
- Every endpoint except `GET /health` and `POST /auth/login` needs a login (see [Authentication](#authentication)): an HttpOnly session cookie, and for every request that changes something (any method but `GET`) the session's CSRF token in the `X-CSRF-Token` header. Without a session the answer is 401 `not_authenticated`; with too low a role, 403 `forbidden`. Every audit row names the logged-in user.
- The OpenAPI description itself is served at `http://127.0.0.1:8000/openapi.json`. (FastAPI's interactive pages `/docs` and `/redoc` are also served by default; they are not part of this contract.)

## Errors

Every error has this body:

```json
{"error": "<short_code>", "detail": "<readable text>"}
```

| Status | When | `error` codes |
|---|---|---|
| 401 | No session, or it expired or was revoked (`not_authenticated`); wrong username or password (`invalid_credentials`) | |
| 403 | The user's role is too low (`forbidden`), or the CSRF token is missing or wrong (`csrf_failed`) | |
| 404 | The id does not exist | `lab_not_found`, `scenario_not_found`, `run_not_found`, `event_not_found`, `alert_not_found`, `incident_not_found`, `response_not_found`; `not_found` for an unknown path |
| 405 | Wrong method on a known path | `method_not_allowed` |
| 409 | The request is valid but the state does not allow it | see each endpoint |
| 422 | A malformed id, body or query (`validation_error`); an unknown lab target on create (`unknown_target`) | |
| 500 | A scenario names a script that is missing or outside `scenarios/scripts/` | `script_not_found`, `script_outside_scripts_dir` |
| 502 | Docker failed while starting, stopping, resetting or reading the lab | `lab_start_failed`, `lab_stop_failed`, `lab_reset_failed`, `lab_runtime_error` |
| 503 | The backend cannot reach PostgreSQL | `database_unavailable` |

## Health

| Method | Path | Body | Returns |
|---|---|---|---|
| `GET` | `/health` | | `200 {"status": "ok", "database": "ok"}`, or 503 `database_unavailable` |

## Authentication

Roles, each including the ones before it: `viewer` (read everything), `operator` (labs, runs, cleanup, request responses, close incidents, target health checks, revoke authorizations), `approver` (approve or reject responses), `admin` (register, verify and authorize targets; users).

| Method | Path | Body | Returns | Errors |
|---|---|---|---|---|
| `POST` | `/auth/login` | `{"username", "password"}` | `200 {user, csrf_token, expires_at}`; sets the `cal_session` (HttpOnly, SameSite=Strict) and `cal_csrf` cookies | 401 `invalid_credentials` (the same for an unknown user), 429 `account_locked` after `LOGIN_MAX_FAILURES` failures in a row |
| `POST` | `/auth/logout` | | `204`; the session is revoked | |
| `GET` | `/auth/me` | | `200` User | |
| `GET` | `/users` | | `200` list of User (admin) | |
| `POST` | `/users` | `{"username", "password", "role"}`; password 10–256 characters | `201` User (admin) | 409 `username_taken`, 422 `weak_password`, `invalid_role` |
| `PATCH` | `/users/{user_id}` | any of `{"role", "is_active", "password"}` | `200` User (admin). The user's sessions end | 409 `last_admin` |

**User:** `id`, `username`, `role`, `is_active`, `created_at`, `last_login_at`. Never a password or hash.

## Labs

| Method | Path | Body | Returns | 409 errors |
|---|---|---|---|---|
| `POST` | `/labs` | `{"name": "...", "target": "shopcloud"}`. `name` 1–100 characters; `target` defaults to `shopcloud` | `201` Lab | `lab_name_taken`. An unknown target is 422 `unknown_target` |
| `GET` | `/labs` | | `200` list of Lab, oldest first, with their **stored** status | |
| `GET` | `/labs/{lab_id}` | | `200` LabDetail. Reading a lab compares its stored status with Docker and corrects it (`running`, `degraded`, `stopped`); the correction is audited | |
| `POST` | `/labs/{lab_id}/start` | | `200` Lab, once the lab's containers are healthy | `target_url_refused`, `lab_conflict` (another lab is running or starting), `lab_busy` (another lab operation is in progress) |
| `POST` | `/labs/{lab_id}/stop` | | `200` Lab | `lab_not_running` (lab is `created` or `stopped`), `lab_busy` |
| `POST` | `/labs/{lab_id}/reset` | | `200` Lab. Recreates every lab container, calls ShopCloud's `/lab/reset`, reverts applied responses. Allowed on a `running` or `degraded` lab | `lab_not_running` (any other status), `run_in_progress` (a run is active in this lab), `target_url_refused`, `lab_busy` |

**Lab:** `id`, `name`, `target`, `environment` (`docker`), `status`, `created_at`, `updated_at`.

**LabDetail:** Lab plus

| Field | Meaning |
|---|---|
| `status_detail` | Why the lab is `degraded` or `stopped` (names the containers that are down), or a note; `null` if all is well |
| `active_run` | `{id, scenario_id, status}` of the run in progress, or `null` |
| `containers` | List of `{service, name, container_id, state, health}` |
| `target_health` | `{reachable, healthy, status_code, body, error}` from ShopCloud's `/health` |
| `target_url` | `{url, allowed, error}`: the configured `SHOPCLOUD_URL` and whether it points into the lab |
| `telemetry` | `{source, loki_url, reachable, error}`: `docker` or `loki`; Loki's reachability is checked only for `loki` |
| `falco` | `{enabled, state, health, healthy}` |

Lab statuses: `created`, `starting`, `running`, `degraded` (some lab container is down; stored when a read finds it), `stopped`, `error`.

## Scenarios and runs

| Method | Path | Body | Returns | 409 errors |
|---|---|---|---|---|
| `GET` | `/scenarios` | | `200` list of `{id, name, category, description, version, target, type}`, one per **valid** file in `scenarios/`; `type` is `application`, `container` or `observation` | |
| `GET` | `/scenarios/{scenario_id}` | | `200` the full scenario definition (format: `contracts/scenario.schema.json`) | |
| `POST` | `/labs/{lab_id}/runs` | `{"scenario_id": "..."}`, nothing else | `201` Run with status `pending`. The run continues in the background | `lab_not_running`, `target_mismatch`, `unknown_target`, `target_url_refused`, `run_in_progress`, `preflight_failed` (names the check) |
| `GET` | `/runs/{run_id}` | | `200` Run | |
| `POST` | `/runs/{run_id}/cleanup` | | `200` Run, now `cleaned_up` | `run_in_progress` (this run, or another run in the same lab, is active), `unknown_target` |

**Run:** `id`, `lab_id`, `scenario_id`, `scenario_version`, `status`, `parameters`, `started_at`, `finished_at`, `error`, `summary` (the script's JSON summary, plus `verification` when the scenario names a post-run check).

Run statuses: `pending`, `running`, `completed`, `incomplete`, `failed`, `cleaned_up`. `completed` means the script finished, every `expected_telemetry` item of the scenario was collected and the script reported no request errors; otherwise a finished run is `incomplete`. `error` says why a run is `failed` or `incomplete`.

## Events and alerts

| Method | Path | Query | Returns |
|---|---|---|---|
| `GET` | `/events` | `run_id`, `event_type`, `since` (date-time), `limit` (1–1000, default 100) | `200` list of Event, oldest first |
| `GET` | `/events/{event_id}` | | `200` Event plus `raw`: the original record |
| `GET` | `/alerts` | `run_id`, `rule_id` | `200` list of Alert, oldest first |
| `GET` | `/alerts/{alert_id}` | | `200` Alert plus `events`: the events that caused it, oldest first |

**Event:** the fields of the common event schema (`contracts/event.schema.json`; see [architecture](architecture.md#the-common-event-schema)): `event_id`, `timestamp`, `source`, `event_type`, `severity`, `source_ip`, `resource`, `message`, `raw_event_reference`, `schema_version`, `scenario_id`, `lab_id`, `run_id`, `username`, `container_id`, `rule_id`, `correlation_key`.

**Alert:** `id`, `rule_id`, `severity`, `title`, `description`, `lab_id`, `run_id`, `incident_id`, `event_count`, `first_event_at`, `last_event_at`, `created_at`.

## Incidents

| Method | Path | Query | Returns | 409 errors |
|---|---|---|---|---|
| `GET` | `/incidents` | `run_id` | `200` list of Incident, oldest first (the dashboard shows them newest first) | |
| `GET` | `/incidents/{incident_id}` | | `200` Incident plus `alerts`, `responses` and `timeline` | |
| `POST` | `/incidents/{incident_id}/close` | no body | `200` Incident, now `closed` | `incident_closed` (already closed), `response_in_progress` (a response is still pending approval) |

**Incident:** `id`, `lab_id`, `run_id`, `title`, `status` (`open` or `closed`), `created_at`, `correlation_key`, `risk_score` (0–100), `risk_explanation`, `risk_level` (a level name from the risk model, for example `high`; `null` if never scored). All three come from the latest risk assessment (see [Risk](#risk)).

**Timeline entry:** `time`, `type` (one of `scenario_started`, `event`, `alert_fired`, `scenario_finished`, `response_requested`, `response_approved`, `response_rejected`, `response_executed`, `response_verified`, `response_failed`, `response_reverted`, `response_inconclusive`, `response_rollback_requested`, `response_rolled_back`, `response_rollback_failed`, `response_cancelled`, `response_skipped`, `response_expired`, `cleanup`, `incident_closed`), `description`, `evidence` = `{kind, id, href, raw_event_reference, source, rule_id}`, where `kind` is `run`, `event`, `alert`, `response` or `audit` and `href` is the API path of the evidence.

## Risk

The risk engine (`app/risk/`, [risk model](risk-model.md)). Reading needs any role; reassessing one incident needs `operator`; reassessing every open incident needs `admin`.

| Method | Path | Body | Returns | Errors |
|---|---|---|---|---|
| `GET` | `/risk/model` | | `200` `{version, source, levels: [{name, min_score}], factors}`: the active model and every weight | |
| `GET` | `/risk/summary` | | `200` `{model_version, open_incidents, by_level: {level: count}, unscored, assessed_with_older_model}`. The last counts open incidents with alerts whose latest assessment used another model version: the ones `POST /risk/reassess` would update | |
| `GET` | `/incidents/{incident_id}/risk` | | `200` Incident risk | `404 incident_not_found` |
| `POST` | `/incidents/{incident_id}/risk/reassess` | none | `200` Incident risk, with a new `manual` assessment | `404 incident_not_found`, `409 nothing_to_assess` (no alerts) |
| `POST` | `/risk/reassess` | none | `200` `{model_version, reassessed: [{id, score, level}]}`: every open incident with alerts, reassessed with trigger `model_changed` | |

**Incident risk:** `incident_id`, `score`, `level`, `explanation`, `model_version` (of the latest assessment), `history`: every Assessment, oldest first.

**Assessment:** `id`, `assessed_at`, `trigger` (`new_alert`, `response_verified`, `response_reverted`, `response_rolled_back`, `manual`, `model_changed`, `migrated`), `actor`, `score`, `level`, `previous_score`, `model_version` (`legacy` for a score from before migration 0005), `factors` = `[{key, points, value, reason}]`, `explanation`.

## Response actions

| Method | Path | Body | Returns | 409 errors |
|---|---|---|---|---|
| `POST` | `/incidents/{incident_id}/responses` | none: the action, its parameters and its target come from the scenario | `201` Response with status `pending_approval`. Nothing is changed yet | `incident_closed`, `response_already_open`, `no_response_defined`, `no_scenario_run`, `action_not_supported`, `invalid_response_parameters`, `unknown_target`, `no_lab`, `lab_not_running`, `target_refused` (the container is not the lab's test container), `no_container`, `several_containers`, `container_not_found`, `container_not_running`, `no_lab_adapter`, `no_account`, `several_accounts`, `not_a_test_account` (suspend_test_account: the evidence must name exactly one lab test account) |
| `POST` | `/responses/{response_id}/approve` | optional `{reason}`; query `wait=false` returns once approved | `200` Response after executing and verifying: `verified`, `failed` or `inconclusive` (or `pending_approval` while a second approver is needed) | `response_not_pending`, `approval_expired`, `already_approved`, `response_out_of_date` (the scenario's response, the policy rule or what it acts on changed since the preview), `earlier_action_pending`, `dependency_not_met`, `resource_busy`, `execution_limit`, `lab_not_running`, `target_refused`, `not_authorized`, `capability_missing`, and the request-time checks again. `403 separation_of_duties` when an approver approves their own request |
| `POST` | `/responses/{response_id}/reject` | optional `{reason}` (required in a multi-action plan) | `200` Response, `rejected`. Nothing is changed | `response_not_pending`; `422 reason_required` |
| `GET` | `/responses/{response_id}` | | `200` Response | |

The response engine adds plans, recommendations, re-verification, rollback and the response list (`GET /responses`): see the [response engine](response-engine.md#api) for every endpoint, role and error. Any body field other than `reason` is ignored.

**Response:** `id`, `incident_id`, `action`, `parameters`, `status`, `requested_at`, `decided_at`, `decided_by`, `executed_at`, `verified_at`, `verification_result` (what was sent and what came back); since 0.6 also `plan_id`, `sequence`, `depends_on`, `adapter`, `target_ref`, `resource_key`, `requested_by`, `impact` (the preview), `impact_fingerprint`, `pre_state`, `expires_at`, `rolled_back_at`, `rollback_result`, `approvals` = `[{decision, decided_by, role, reason, preview_fingerprint, decided_at}]` and `attempts` = `[{kind, actor, started_at, finished_at, outcome, result, error}]`.

Response statuses: `proposed`, `pending_approval`, `approved`, `rejected`, `executed`, `verified`, `failed`, `inconclusive`, `reverted`, `rolled_back`, `rollback_failed`, `cancelled`, `expired`, `skipped` ([meanings](response-engine.md#statuses)). Actions: `temporary_rate_limit` and `stop_container`. (`isolate_container` is accepted in a scenario file but gives `action_not_supported`.)

## Targets

Applications registered by URL that run outside CloudAttackLab, each through a connector (`app/connectors/`). Reading needs any role; registering, verifying and authorizing need `admin`; a health check and revoking need `operator`.

| Method | Path | Body | Returns | Errors |
|---|---|---|---|---|
| `GET` | `/targets/connectors` | | `200 {connection_methods, connectors}`: every connection method (with `available` and, if not, `planned_phase`) and each connector's form: `config_fields`, `secret_fields`, `runs_scenarios`, `response_actions`, `telemetry_sources` | |
| `GET` | `/targets` | | `200` list of Target | |
| `POST` | `/targets` | `{"name", "kind", "base_url", "config": {...}, "secrets": {...}, "criticality"}`. `kind` is `shopcloud` or `http`. For `shopcloud`, `integration_key` and `control_token` may also be top-level fields | `201` TargetDetail. Nothing is sent to the target | 422 `unsupported_kind`, `url_refused`, `invalid_config`, `invalid_secrets`, `invalid_criticality`; 409 `target_name_taken` |
| `GET` | `/targets/{id}` | | `200` TargetDetail | `target_not_found` |
| `POST` | `/targets/{id}/verify` | | `200` TargetDetail: the connector's connection check (ShopCloud: `/health` and the signed handshake; HTTP: one GET of the health path) | 502 `handshake_failed` |
| `POST` | `/targets/{id}/verify-telemetry` | | `200` TargetDetail | 409 `not_verified`, `telemetry_not_supported`; 502 `telemetry_check_failed` |
| `POST` | `/targets/{id}/health` | | `200` TargetDetail with `health_status` | |
| `POST` | `/targets/{id}/authorizations` | `{"scenario_ids", "duration_minutes", "max_runs", "acknowledgement": true}`. Recorded under the logged-in user (`authorized_by` in the body is ignored) | `201` Authorization | 409 `not_verified`, `scenarios_not_supported`, `authorization_active`; 422 `scenario_not_allowed`, `capability_missing`, `acknowledgement_required`, `invalid_duration` |
| `POST` | `/targets/{id}/authorizations/{authorization_id}/revoke` | | `200` Authorization | 409 `authorization_not_active` |

**Target:** `id`, `name`, `kind`, `connection_method`, `base_url`, `resolved_ip`, `port`, `status` (`registered`, `verified`, `disabled`), `instance_id`, `app_version`, `capabilities` (features the target reported), `verified_at`, `telemetry_verified_at`, `criticality`, `health_status`, `last_health_at`, `last_health_error`, `lab_id`, `created_at`, `active_authorization`. Never a secret.

**TargetDetail** adds `config`, `authorizations`, `telemetry_sources` and `capability_checks`: a list of `{capability, status, reason}` where `capability` is `connection`, `telemetry`, `scenario:<id>` or `response:<action>` and `status` is `supported`, `unverified` or `unsupported`. A run (`POST /labs/{id}/runs`) or response approval against a target is refused with 409 `capability_missing` unless the matching capability is `supported`.

## Reports and audit

| Method | Path | Query | Returns |
|---|---|---|---|
| `GET` | `/runs/{run_id}/report` | | `200` the run report (JSON): `report_version`, `generated_at`, `lab`, `scenario`, `run`, `script_summary`, `telemetry` (expected and collected), `detection` (`rule`, `threshold`, `window_seconds` of an attack scenario's rule, null for an observation run, and `rules`: every rule the run was checked against, with `threshold`, `window_seconds` and `taken_from`), `alerts` (with `threshold_crossed_at` and `detection_latency_seconds`, the time from the threshold-crossing event to the alert), `incidents`, `responses`, `post_run_verification`, `cleanup` |
| `GET` | `/audit` | `object_type`, `object_id`, `action`, `limit` (1–1000, default 100) | `200` list of `{id, timestamp, actor, action, object_type, object_id, detail}`, **newest first** |

Audit actions: `auth.login`, `auth.login_failed`, `auth.logout`, `user.created`, `user.updated`, `target.registered`, `target.register_refused`, `target.verified`, `target.verify_failed`, `target.telemetry_verified`, `target.telemetry_verify_failed`, `target.health_changed`, `target.authorized`, `target.authorization_revoked`, `lab.start`, `lab.stop`, `lab.reset`, `lab.status_corrected`, `run.start`, `run.finish`, `run.failure`, `cleanup`, `response.requested`, `response.approved`, `response.rejected`, `response.executed`, `response.verified`, `response.failed`, `response.reverted`, `incident.closed`.

## History

The endpoints were added in this order (build steps from the README's history): health and labs in step 3; scenarios and runs in step 4; events and alerts in step 5; responses and audit in step 7; incidents and the run report in step 9; `POST /incidents/{id}/close`, the `incomplete` run status, `degraded` labs, `active_run` and `target_url` in the fixes for the [November 2026 audit](audit-2026-11.md); `/targets` in the presentation integration (PR #20); `/auth`, `/users`, `/targets/connectors`, `/targets/{id}/health` and `capability_checks` in Phase 1 (version 0.4).
