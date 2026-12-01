# Phase 0: repository audit, target architecture and roadmap

| | |
|---|---|
| Audited | `main` at `26f5f69` (merge of PR #20, presentation integration), 30 November 2026 |
| Method | Read the backend, ShopCloud, rules, scenarios, migrations, Compose files, frontend and docs. Ran the unit test suites and the frontend lint and build. No application code, migration or configuration was changed; this file is the only file written. |
| Status | Plan approved on 30 November 2026. Phase 1 done on branch `phase-1-core-architecture`: see [Phase 1 status](#phase-1-status). |

Markers: ✅ exists and verified in code · ⚠️ risk or constraint found · 🆕 proposed

---

## 1. Current architecture

A modular monolith, deliberately small (about 4,700 lines of backend Python, 2,350 lines of React pages).

```
Browser ──► frontend (nginx, React 19 + Vite, 127.0.0.1:5173, host network)
               │ /api/v1
               ▼
           backend (FastAPI, one process, 127.0.0.1:8000, host network, Docker socket mounted)
             ├─ lab_manager      start/stop/reset the bundled lab through `docker compose` (LabAdapter)
             ├─ targets          registered external targets: URL policy, HMAC handshake, authorizations
             ├─ scenario_engine  YAML scenarios → pre-flight → script in a background thread → telemetry → detection → cleanup
             ├─ telemetry        sources (Docker logs, Loki, Docker events, Falco, ShopCloud integration feed) → normalize → events
             ├─ detection        YAML count-over-window rules → alerts (with linked evidence)
             ├─ incidents        correlation of a run's alerts → incidents, risk score, timeline
             ├─ response_manager request → approve/reject → execute → verify → revert
             ├─ reports          per-run JSON report
             └─ audit            append-only audit_log rows
               │
               ▼
           PostgreSQL 16 (Alembic, 3 migrations, applied by `alembic upgrade head` at container start)

lab/docker-compose.lab.yml   bundled ShopCloud (127.0.0.1:8081), test_container, optional Falco
shopcloud/docker-compose.yml standalone ShopCloud (127.0.0.1:8090) with the HMAC integration API
monitoring profile           Loki, Alloy, Grafana (optional)
```

Key properties that must be preserved:

- ✅ Fully local; every port bound to 127.0.0.1; no cloud dependency anywhere.
- ✅ Telemetry is genuine: every event comes from a ShopCloud log record, a Docker event or a Falco alert, with `raw_event_reference` and the raw record kept as evidence.
- ✅ Nothing is sent to a target from a request body: actions, parameters and the target address come from scenario files and stored, policy-checked target rows.
- ✅ Every state change is audited.

## 2. Existing modules and features

| Area | What exists | Where |
|---|---|---|
| Lab Manager | Create/start/stop/reset bundled lab; status reconciled with Docker on read; fixed `docker` commands only | `backend/app/lab_manager/` |
| Target guard | `SHOPCLOUD_URL` must be loopback on the lab's published port or a lab-project container | `lab_manager/target_guard.py` |
| Target Management | Register a ShopCloud by URL; IP-literal allowlist (`127.0.0.0/8`, port 8090 by default) with pinned resolved IP; HMAC handshake; telemetry verification with a nonce event; scoped, time-boxed, run-budgeted authorizations; revoke | `backend/app/targets/` |
| Scenario Engine | YAML scenarios validated against `contracts/scenario.schema.json`; pre-flight checks; script runner (subprocess for HTTP, fixed `docker exec` for container); observation runs; automatic cleanup on failure/timeout; one active run per lab | `backend/app/scenario_engine/` |
| Telemetry | `TelemetrySource` protocol; Docker logs, Loki, Docker events, Falco, `IntegrationFeedSource`; ingest with de-duplication by `raw_event_reference` | `backend/app/telemetry/` |
| Detection | Count-over-window rules in YAML, grouped by fields, `match` filter, one alert per run+group, evidence linked | `backend/app/detection/`, `rules/` |
| Incidents | Correlation inside one run (shared resource + shared IP or username); close; evidence timeline | `backend/app/incidents/` |
| Risk | Fixed, explained 0–100 formula | `incidents/risk.py` |
| Response | `temporary_rate_limit`, `stop_container`; approval; verification; revert on cleanup/reset; risk refresh | `backend/app/response_manager/` |
| Reports | Per-run JSON report (latency, evidence counts) | `backend/app/reports/` |
| Frontend | 12 pages: Overview, Lab, Targets, Scenarios, Runs, Events, Alerts, Incidents, Response Center, Reports, Report, Settings | `frontend/src/pages/` |
| ShopCloud | Shop app with test accounts, rate limit control, reset, JSON security log, HMAC `/integration/v1` (handshake, telemetry test, event feed) with timestamp skew ±60 s and a nonce cache | `shopcloud/shop/` |
| Tooling | `scripts/*.sh` setup/start/stop/status/reset; evaluation harness and charts | `scripts/`, `tools/`, `evaluation/` |

API surface (all under `/api/v1`): `health`; `labs` (CRUD, start, stop, reset); `scenarios`, `labs/{id}/runs`, `runs/{id}`, `runs/{id}/cleanup`, `runs/{id}/report`; `events`, `alerts`; `incidents`, `incidents/{id}/close`; `incidents/{id}/responses`, `responses/{id}/approve|reject`, `audit`; `targets` (register, get, verify, verify-telemetry, authorizations, revoke).

## 3. Database schema and relationships

Migrations: `0001_initial_tables`, `0002_scenario_run_summary`, `0003_targets`. All have downgrades.

```
users (unused)

labs 1──* scenario_runs
labs 1──1 targets 1──* target_authorizations
labs/scenario_runs 1──* events            (run_id, lab_id nullable)
alerts *──* events  via alert_events      (evidence)
incidents 1──* alerts
incidents 1──* response_actions
audit_log                                 (object_type + object_id, no FKs)
```

Notes:

- ⚠️ Status columns are free strings checked in Python; no CHECK constraints.
- ⚠️ `targets.integration_key` and `targets.control_token` are stored in plain text in an ordinary table (write-only through the API, but readable by anyone with database access or a backup).
- ⚠️ Risk is a single `risk_score` + `risk_explanation` on `incidents`; there is no history.
- ⚠️ Response actions carry one approval (`decided_by`), one execution, one verification result, and `reverted` as a status. No separate recommendation, impact or rollback record.
- ⚠️ Detection rules and scenario definitions live only in YAML; the database stores their ids as strings (no FK), which is fine but means rule and scenario versions are not recorded on alerts.
- ⚠️ Unit tests run on SQLite. There is no test that applies the migrations to PostgreSQL and compares them with the models.

## 4. Existing attack scenarios

| Scenario | Type | Target | Telemetry | Rule | Response | Status |
|---|---|---|---|---|---|---|
| `authentication_abuse` | application | ShopCloud (bundled or registered) | ShopCloud `authentication_failure` | `repeated_failed_logins` (10/60 s) | `temporary_rate_limit` + `login_returns_429` | ✅ full |
| `unauthorized_resource_access` | application | ShopCloud | `authorization_denied` (403) | `repeated_access_denied` (5/60 s) | none | ✅ full, no response |
| `suspicious_container_activity` | container | `test_container` | Docker exec event, Falco | `suspicious_container_process` (1) | `stop_container` + `container_not_running` | ✅ full |
| `benign_baseline` | observation | lab | everything | every rule | — | ✅ false-positive measurement |

So: **3 attack scenarios, 3 rules, 2 response actions.** None has a MITRE ATT&CK mapping.

## 5. Current detection engine

- ✅ Threshold rules only (`event_type` + `match` + `group_by` + threshold/window). A threshold of 1 acts as a signature rule.
- ✅ Every alert links its contributing events; explanations are generated from the rule.
- ⚠️ Rules are evaluated **once, at the end of a run, over that run's events only**. There is no continuous detection, so nothing outside a run is ever detected.
- ⚠️ Rules are coupled to scenarios: an attack run is checked only against its own scenario's rule. A run that triggers a different rule is not alerted on.
- ⚠️ Events are attached to runs **by time window**; any concurrent traffic is attributed to the run (documented, observed in the evaluation).
- ⚠️ Every ShopCloud event has the Docker gateway as `source_ip`, so per-client detection and per-client response are impossible in the bundled lab.
- ⚠️ No confidence, no MITRE mapping, no sequence/multi-stage rules, no cross-run dedup, no coverage view.

## 6. Current risk engine

`compute_risk` is a pure function: highest severity (10–80) + events over threshold (2 each, ≤20) + extra correlated alerts (5 each, ≤15) − 20 for a verified, still-applied response. Every line is in the stored explanation. It is honest and tested, but:

- ⚠️ Weights are constants in code, not configuration.
- ⚠️ No asset criticality, confidence, attack stage, ongoing-ness or business impact.
- ⚠️ No history: recalculation overwrites the previous score.
- ⚠️ It reads the threshold back through the scenario engine (`scenario_threshold`), which couples risk to scenario files.

## 7. Current response engine

- ✅ Strong safety: action and parameters come from the scenario, never the request; the container to stop comes from evidence and is re-checked against labels before `docker stop`; external targets need an active authorization; one open response per incident; a process-wide lock prevents double approval; every stage is audited; failures never leave a response `approved`.
- ⚠️ One action per incident, fixed by the scenario. No recommendation step, no alternatives, no ranking.
- ⚠️ Approval, execution and verification happen synchronously inside the approve HTTP request.
- ⚠️ No impact preview, no policy for automatic safe actions, no retry/recovery for failed actions, no explicit rollback endpoint (revert happens only as a side effect of cleanup or lab reset).
- ⚠️ Actions are hard-coded in `ResponseManager` (`if action == "stop_container"`). There is no adapter interface, so adding AWS actions means editing the core.
- ⚠️ `isolate_container` is accepted by the schema but returns 409.

## 8. Existing ShopCloud integration

- ✅ Bundled mode: lab Compose project, reached on 127.0.0.1:8081 with the lab control token; logs read from Docker or Loki.
- ✅ Standalone mode: own Compose project on 127.0.0.1:8090. CloudAttackLab registers it, pins the resolved IP, re-checks the URL policy before every call, never follows redirects, caps response size, and talks to `/integration/v1` with HMAC-SHA256 request signatures (method, path+query, timestamp, nonce, body hash), ±60 s clock skew, a 120 s nonce replay cache, and **signed responses bound to the request nonce**, so an impostor cannot feed telemetry.
- ✅ Telemetry: authenticated pull of the buffered security log (`IntegrationFeedSource`). Push was deferred to V1.1 by decision on 20 November 2026.
- ⚠️ Attacks against a registered ShopCloud still use the plain HTTP `TargetClient` with the control token for rate-limit and reset; that token is a bearer secret, not HMAC.
- ⚠️ ShopCloud's nonce cache and event buffer are in memory; a ShopCloud restart loses the buffer (events not yet pulled are gone) and clears the nonce cache (replay window limited by the ±60 s skew).

## 9. Test coverage and results

Run on 30 November 2026, WSL 2 Ubuntu, Python venv `~/.venvs/cloudattacklab`:

| Suite | Command | Result |
|---|---|---|
| Backend unit + API | `python -m pytest -q` (repo root) | **343 passed**, 8 deselected (integration), 9 deprecation warnings, 59 s |
| ShopCloud | `python -m pytest -q` (in `shopcloud/`) | **43 passed**, 1 warning, 8 s |
| Frontend lint | `npm run lint` (Windows, Node 24) | **clean** |
| Frontend build | `npm run build` | **built** (379 kB JS, 111 kB gzip) |
| Integration (`-m integration`, real Docker lab) | not run | **not executed in this audit** |

Warnings are Starlette deprecations (`httpx` with `TestClient`, `timeout` argument); harmless today, worth pinning before an upgrade.

Coverage shape:

- 33 backend test files, 4 ShopCloud test files; 351 backend test cases (343 unit + 8 integration) and 43 ShopCloud cases.
- Unit tests use in-memory SQLite with fake adapters and fake target clients: fast, no Docker.
- 8 files are `@pytest.mark.integration` and start the real Docker lab; they are excluded by default (`pytest.ini`) and **were not run in this audit** (they recreate the lab).
- ⚠️ No frontend tests (no Vitest/RTL). No migration test against PostgreSQL. No coverage measurement. No CI configuration in the repository.

## 10. Technical debt and architectural risks

Ordered by how much they block the roadmap.

| # | Issue | Why it matters for the roadmap | Severity |
|---|---|---|---|
| D1 | **No authentication or RBAC**; every audit row is `anonymous` | Unacceptable once responses can touch real AWS IAM. Approval must mean "an authorized person approved". | Blocker for Phase 5 |
| D2 | **Telemetry and detection are run-scoped only** | CloudTrail → EventBridge → SQS is a continuous stream; detection, correlation and risk reassessment on new evidence all need continuous ingestion. This is the largest structural change. | Blocker for P2–P5 |
| D3 | **Run attribution by time** and **single gateway source IP** | Behavioural detection, per-client response and clean experiments are not possible. | High |
| D4 | Response actions hard-coded, synchronous, one per incident | Blocks the response engine and AWS adapters. | High |
| D5 | Rules coupled to scenarios; risk reads scenario thresholds | Blocks scenario-independent detection and the new risk engine. | High |
| D6 | Secrets in plain text in `targets` | Must be fixed before storing any AWS role/external-id configuration. | High |
| D7 | Background work in in-process threads; runs orphaned on restart; locks are in-process | Fine for one process; needs a small durable job model once ingestion and response execution become background work. | Medium |
| D8 | `scenario_engine/service.py` is 765 lines and owns orchestration, telemetry feeds, cleanup and target resolution | Hard to extend per connector type. | Medium |
| D9 | No PostgreSQL migration tests, no CI, no frontend tests | Risky as the schema grows. | Medium |
| D10 | Dashboard shows only the first lab; no paging/filters | UI phase. | Low |
| D11 | Backend mounts the Docker socket with host networking | Documented and accepted for a local lab; keep it, but never expose the API beyond 127.0.0.1. | Accepted |

## 11. Proposed target architecture

Stay a modular monolith: one FastAPI process, one PostgreSQL, Docker Compose. No message broker, no new services. Add internal boundaries instead.

```
                      ┌────────────────────────── Connectors (pluggable, optional) ──────────────────────────┐
                      │ bundled_lab   shopcloud_hmac   http_basic   log_source   aws (opt.)   kubernetes (opt.)│
                      │   each implements TargetConnector: verify · discover_capabilities · telemetry       │
                      │   sources · scenario executors · response adapters                                  │
                      └──────────────┬──────────────────────────────┬─────────────────────────┬─────────────┘
                                     │ raw records                  │ execute                  │ act / verify / rollback
                                     ▼                              │                          │
 Ingestion worker (in-process scheduler) ─► normalize (Event v2) ─► events ─► Detection (continuous + per run)
                                                                              │  threshold · signature · sequence
                                                                              ▼
                                                                  alerts (fingerprint, dedup, confidence, MITRE)
                                                                              ▼
                                                     Correlation ─► incidents + attack_chain stages + timeline
                                                                              ▼
                                         Risk engine (config weights, history) ◄──────────── verified outcomes
                                                                              ▼
                                   Response engine: policies → recommendations → impact preview → approval
                                                    → execution job → verification → rollback, all audited
```

### 11.1 Universal Target Connector

```python
class TargetConnector(Protocol):
    kind: str                       # "bundled_lab", "shopcloud", "http", "log_source", "aws", "kubernetes"
    def config_schema(self) -> type[BaseModel]: ...          # drives the dynamic registration form
    def verify_connection(self, target) -> CheckResult: ...  # reachability + authentication
    def verify_telemetry(self, target) -> CheckResult: ...   # proves a fresh record arrives end to end
    def discover_capabilities(self, target) -> CapabilitySet: ...
    def telemetry_sources(self, target) -> list[TelemetrySource]: ...   # existing protocol, kept
    def scenario_executor(self, target, scenario) -> ScenarioExecutor | None: ...
    def response_adapter(self, target, action: str) -> ResponseAdapter | None: ...
    def health(self, target) -> HealthStatus: ...
```

Capabilities are explicit and verified, never assumed:

| Capability | Meaning | Example source of truth |
|---|---|---|
| `connection` | Reachable and authenticated | health / handshake / STS `GetCallerIdentity` |
| `telemetry.pull`, `telemetry.push` | A verified telemetry path | nonce test event / SQS test message |
| `scenario:<id>` | Target-side support for a scenario | handshake `capabilities` + scenario `requires` |
| `response:<action>` | A response adapter and the permission for it | separate response role / control token |

A plain `http` target therefore gets `connection` only, and the UI shows every other capability as **unsupported, with the reason**. The existing scenario `requires` list becomes enforced against the verified set.

Mapping of what exists today: the bundled lab becomes `bundled_lab`; the registered ShopCloud becomes `shopcloud` (same HMAC client, same URL policy, same authorization rules). No behaviour changes; the existing tests must keep passing unmodified.

### 11.2 Telemetry and Event v2

- Keep `events` and add nullable columns: `target_id`, `provider`, `actor` (principal ARN/user), `action` (e.g. `iam:AttachUserPolicy`), `outcome`, `cloud_account`, `region`, `ingested_at`, `synthetic` (bool, for clearly labelled simulated events). Schema version `1.1`, backward compatible.
- New event types for cloud (`cloud_api_call`, `iam_change`, `storage_policy_change`, `compute_change`, …), added to the enum and the JSON contract.
- An in-process ingestion scheduler polls each enabled `telemetry_source` (Docker logs, Loki, ShopCloud feed, SQS) with a stored cursor, independent of runs. Runs still collect their own window for reports.
- Run attribution by marker instead of time where possible: a `X-CAL-Run` header for ShopCloud scenario traffic, a `cal-run-<id>` STS role-session name for AWS. Time windows remain the fallback, and the report says which was used.
- Distinct source IPs: run HTTP scenarios from a small `attacker` container on the lab network instead of the backend's host network, so ShopCloud sees a real, distinct client address. (Fixes D3 without trusting `X-Forwarded-For`.)

### 11.3 Detection and correlation

- Rules gain `mitre` (tactic, technique ids), `confidence` (low/medium/high, stated reason), `kind: threshold | signature | sequence`, and a `version`.
- `sequence` rules: ordered steps with a max gap, keyed by actor or resource (e.g. failed logins → success → bulk read = multi-stage).
- Detection runs continuously on new events (incremental windows) and per run; rules are no longer limited to the scenario's own rule.
- Alert fingerprint `(rule_id, group key, time bucket)` suppresses duplicates; repeated hits increment a counter on the open alert.
- Correlation across runs and continuous telemetry by actor + resource + time proximity; incidents get ordered `attack_chain` stages (MITRE tactic order).
- Coverage: scenario → expected rules → fired/not fired per run; MITRE matrix of rules and scenarios.
- No ML claims. "Behavioural" means explicit baselines (e.g. a principal's first use of an API or region), only where the telemetry supports it.

### 11.4 Risk engine

- `risk_model.yaml` (versioned): factors, weights, caps. Factors: severity, confidence, asset criticality (set on the target), attack stage reached, related alert count, ongoing (events in the last N minutes), mitigations in place, verified response outcome, business impact (target tag).
- Pure function `assess(incident_snapshot, model) -> Assessment(score, level, factors[], model_version)`; every factor has points, input value and a sentence.
- `incident_risk_assessments` table: one row per assessment with trigger (`new_alert`, `response_verified`, `response_rolled_back`, `manual`, `model_changed`). `incidents.risk_score` stays as the latest value for compatibility.
- Trend endpoint and chart from the history table.

### 11.5 Response engine

- **Action catalog** in code: each action declares adapter, `disruptive` (bool), `reversible` (bool), required capability, parameter schema, impact template, verification check, rollback.
- **Policies** (`response_policies.yaml`, overridable in DB later): match on rule/MITRE/severity/confidence/risk level/target kind → candidate actions with priority, and `auto_execute` allowed **only** for actions that are non-disruptive and reversible, and only on targets marked as lab.
- **Recommendations**: generated per incident, ranked, each with reason, affected resource, permission change, operational impact, reversibility. Several per incident.
- **Impact preview**: computed by the adapter in dry-run mode (e.g. the IAM policy that would be attached, the container that would stop) and stored with the recommendation.
- **Execution** as a durable job row (`pending → running → succeeded|failed`), run by the same in-process worker, with retry for transient errors and a recovery sweep at startup (fixes the orphaned-run class of bug for responses).
- **Verification** per action; **rollback** as an explicit, approved action where `reversible`; cleanup and reset keep their existing revert behaviour.
- **Approval**: requester and approver recorded; disruptive actions require the `approver` role; optional two-person rule (configurable).
- Adapters: `LocalLabAdapter` (rate limit, stop/isolate container), `ShopCloudAdapter` (rate limit, disable test account, revoke sessions), `AwsAdapter` (attach deny-all inline policy / deactivate access key / block S3 public access / isolate EC2 via security group / revoke role sessions), each restricted to tagged lab resources.
- The AI module (Phase 7) may only create recommendations; it can never approve or execute.

### 11.6 AWS connector (optional)

- `boto3` installed as an optional extra (`requirements-aws.txt`); the backend starts and every page works without it.
- Registration stores account id, regions, `monitor_role_arn`, `response_role_arn` (separate), external id reference, SQS queue URL. No access keys stored. Base credentials come from the standard AWS credential chain on the host (environment/profile, ideally SSO), used only to call `sts:AssumeRole`.
- Verification: `GetCallerIdentity` via each role, `iam:SimulatePrincipalPolicy` (or a dry-run call) for required permissions, SQS test message round trip.
- Scope guard on every call: account id allowlist, region allowlist, and the resource tag `cloudattacklab:lab=true`. Anything else is refused before boto3 is called and audited.
- **Safe AWS lab mode**: a CloudFormation template in the repo (`aws/lab-stack.yaml`) that the user deploys themselves into a sandbox account: CloudTrail trail, EventBridge rule, SQS queue, the two roles, and tagged test resources (a test IAM user/role, a test bucket, a stopped `t3.micro` or no EC2 at all by default). CloudAttackLab never creates the stack.
- Tests: `moto` for unit tests (dev dependency), plus an opt-in `aws` pytest marker for a dedicated test account.
- Provider-neutral core: the engines see `Event`, `ResponseAdapter` and `CapabilitySet` only; Azure/GCP would add connectors, not engine changes.

### 11.7 Security model additions

- Local accounts using the existing `users` table (password hashed with `hashlib.scrypt`, no new dependency), HttpOnly session cookie, CSRF token on state-changing requests; first admin created by `scripts/setup.sh`.
- Roles: `viewer`, `operator` (run scenarios, request responses), `approver` (approve disruptive actions), `admin` (targets, policies, users).
- Secrets moved to `target_secrets` (separate table), encrypted with Fernet using `CAL_SECRET_KEY` from `.env` (adds `cryptography`, justified). Secrets are never returned, never logged; an audit `detail` redaction helper is added and tested.
- Keep every bind on 127.0.0.1.

### 11.8 Proposed new tables (one migration per phase)

| Table | Phase | Purpose |
|---|---|---|
| `targets` (+ columns `connection_method`, `config` JSON, `criticality`, `is_lab`, `health_status`, `last_health_at`) | 1 | Generalize the existing table rather than replace it |
| `target_secrets` | 1 | Encrypted secrets, FK to target |
| `target_capabilities` | 1 | Verified capability, when, evidence |
| `telemetry_sources` | 1 | Source per target, kind, enabled, cursor, last success/error |
| `user_roles` (or `users.role`) , `users` columns | 1 | RBAC |
| `incident_risk_assessments` | 2 | Risk history |
| `response_recommendations` | 3 | Ranked candidates with impact preview |
| `response_actions` (+ `recommendation_id`, `adapter`, `requested_by`, `impact` JSON, `rollback_of`) | 3 | Existing table extended; it remains the execution record |
| `response_approvals` | 3 | One row per approval/rejection (supports two-person rule) |
| `response_attempts` | 3 | Execute / verify / rollback attempts with result and error |
| `alerts` (+ `fingerprint`, `confidence`, `mitre`, `rule_version`, `hit_count`) | 4 | Dedup and mapping |
| `attack_chain_stages` | 4 | Ordered stages per incident |
| `cloud_accounts` | 5 | AWS account registration (no keys) |
| `cloud_resources` | 5 | Discovered, tagged lab resources in scope |

Response policies, detection rules, scenarios and the risk model stay as versioned YAML in the repository (reviewed like code), with their version recorded on each alert, recommendation and assessment. All migrations additive and reversible; no table is dropped, no database reset.

## 12. Implementation roadmap

Each phase ends with: tests written and passing, docs updated, one or more reviewable commits on a feature branch, and a pause for your review. Nothing is pushed without approval.

| Phase | Scope | Main deliverables | Depends on |
|---|---|---|---|
| **1 Core architecture** | Connector interface; migrate `bundled_lab` and `shopcloud` onto it with no behaviour change; capability model and enforcement of `requires`; secret store; local auth + RBAC; Event v1.1 columns; ingestion scheduler skeleton with cursors; PostgreSQL migration test; CI-like `scripts/test.sh` | Migration 0004, `app/connectors/`, `app/auth/`, login page | — |
| **2 Risk engine** | Configurable model, factors, history, reassessment triggers, trend API, explanations | Migration 0005, `app/risk/`, risk panel + trend chart | 1 |
| **3 Response engine** | Action catalog, adapters for existing actions, policies, recommendations, impact preview, approvals, jobs, verification, rollback endpoint, recovery sweep | Migration 0006, `app/response/`, Response Center rework | 1, 2 |
| **4 Detection and correlation** | Rule v2 (MITRE, confidence, signature, sequence), continuous detection, fingerprint dedup, cross-run correlation, attack-chain stages, coverage API, attacker container + run markers | Migration 0007, new rules, coverage page | 1 (2 and 3 consume it) |
| **5 AWS** | Connector, registration, STS roles, permission check, SQS ingestion, CloudTrail normalization, scope guard, AWS response adapters, lab-stack template, moto tests | Migration 0008, `app/connectors/aws/`, AWS guide + IAM docs | 1–4 |
| **6 Scenario library** | Bring to 10 fully working, then expand toward 15 | See below | 4 (5 for AWS ones) |
| **7 Kubernetes + AI** | Optional K8s connector (kind/k3d lab, audit log ingestion, RBAC scenario); optional AI analyst (summaries, explanations, draft recommendations only) | Optional extras | 1–6 |
| **8 Frontend & reporting** | Multi-lab/target views, telemetry explorer with filters/paging, incident investigation, timelines, MITRE coverage, downloadable incident report (HTML/PDF via browser print), audit history | Pages + Vitest tests | Incrementally from 2 onward |
| **9 Release** | Full test run incl. integration, security review, local-only and AWS-disconnected verification, migration upgrade/downgrade on a copy of real data, Docker start/stop, docs | Release notes | All |

Phase 6 order, "fully functional first":

| # | Scenario | Target | Needs |
|---|---|---|---|
| 1–3 | Existing three (add MITRE, recommendations) | lab | — |
| 4 | SQL injection (detection of injection patterns against a deliberately vulnerable, lab-only ShopCloud search endpoint) | ShopCloud | ShopCloud change |
| 5 | API abuse / excessive requests | ShopCloud | attacker container for distinct IP |
| 6 | Session abuse (token reuse after logout / from a second client) | ShopCloud | ShopCloud session telemetry |
| 7 | Simulated data exfiltration (bulk export by a valid user, labelled simulated) | ShopCloud | — |
| 8 | Multi-stage chain (brute force → login → bulk read) | ShopCloud | sequence rules |
| 9 | Container privilege abuse (fixed privileged-op attempt in test container, Falco) | lab | Falco |
| 10 | Suspicious AWS API activity (enumeration burst from the lab role) | AWS lab | Phase 5 |
| 11–15 | IAM privilege escalation sim, IAM policy misconfiguration, public S3 exposure, compromised credential use, suspicious EC2 activity | AWS lab | Phase 5 |
| later | Kubernetes RBAC misconfiguration | K8s | Phase 7 |

## 13. Effort and dependencies

Estimates for one developer working with an assistant, assuming the current pace and that each phase is reviewed before the next starts. They are ranges, not commitments.

| Phase | Estimate | External dependency |
|---|---|---|
| 1 | 4–6 days | `cryptography` |
| 2 | 2–3 days | — |
| 3 | 5–7 days | — |
| 4 | 5–7 days | — |
| 5 | 7–10 days | AWS sandbox account (only for opt-in tests), `boto3`, `moto` (dev) |
| 6 | 6–10 days for scenarios 4–10; 4–6 more for 11–15 | Phase 5 for AWS scenarios |
| 7 | 5–8 days | kind/k3d (optional), an LLM API key (optional) |
| 8 | 5–8 days, spread over phases | Vitest (dev) |
| 9 | 3–4 days | — |

Critical path: **1 → 2 → 3 → 4 → 5**. The connector interface, auth and continuous ingestion in Phase 1 are the foundation everything else stands on; doing AWS before them would mean building it twice.

## Phase 1 status

Done (30 November 2026), with tests:

- Login, sessions, CSRF, lockout, four roles on every endpoint, user management, audit actor = logged-in user (`app/auth/`, `test_auth.py`).
- Encrypted target secrets with a key outside the database; migration of existing plain-text secrets (`app/secret_store.py`, `test_secret_store.py`).
- `TargetConnector` interface with the ShopCloud integration moved onto it unchanged, and a new plain HTTP connector; capability evaluation from verified facts, enforced on authorization, run start and response approval; target health checks; planned connection methods listed as unavailable (`app/connectors/`, `test_connectors.py`).
- Event schema 1.1 (optional provider-neutral fields), filled from ShopCloud records where present.
- `telemetry_sources` and `target_capabilities` tables; migration 0004, tested on PostgreSQL for upgrade, data move, parity with the models and downgrade (`test_migrations_postgres.py`, `scripts/test.sh --postgres`).
- Dashboard login page, user menu, role-aware actions, connector-driven registration form, capability list, users on the Settings page.

Changed from the plan, and why:

- **The continuous ingestion scheduler moved to Phase 4.** Collecting outside runs before detection is continuous would store a run's events first as unattributed rows, and the run's own collection would then skip them as duplicates, breaking that run's detection. The `telemetry_sources` table (with `enabled` and `cursor`) is in place for it.
- **The bundled lab stays on the Lab Manager path.** Only registered targets go through connectors. Moving the bundled lab (Docker Compose start/stop/reset) behind the same interface is part of the Docker connector, listed as not available yet.
- **Not done in Phase 1:** splitting `scenario_engine/service.py` (D8) and CI configuration (D9). `scripts/test.sh` runs every suite locally.

## Phase 2 status

Done (30 November 2026), with tests:

- `app/risk/`:
  - a versioned risk model in `risk_model.yaml`, validated strictly; an invalid file stops the start-up with the reason;
  - a pure `assess(snapshot, model)` that states every factor's points, input value and reason;
  - `RiskEngine` for snapshots, storage and triggers (`test_risk_engine.py`).
- Factors: severity, volume over threshold, correlated alerts, asset criticality (the target's, or the bundled lab default), ongoing activity, verified response. Levels: low, medium, high, critical.
- The default model gives the same score as the previous heuristic for every bundled-lab incident; a test checks this over a grid of inputs. All existing tests pass unchanged.
- Migration 0005:
  - `incidents.risk_level` and `incident_risk_assessments`;
  - existing scores are kept and recorded as `legacy` history rows;
  - tested on PostgreSQL for upgrade, backfill and downgrade.
- Triggers: `new_alert`, `response_verified`, `response_reverted`, `manual` (operator), `model_changed` (admin). Manual and model-wide reassessment are audited.
- API: `GET /risk/model`, `GET /risk/summary`, `GET /incidents/{id}/risk` (history = trend), `POST /incidents/{id}/risk/reassess`, `POST /risk/reassess`.
- Dashboard: level badge, risk history with a trend line and Reassess on the incident page, and a Risk model panel on Settings. Docs: [risk model](../risk-model.md).

Changed from the plan, and why:

- **The model file lives in the backend package** (`backend/app/risk/risk_model.yaml`), not in a mounted folder. It is versioned with the code and needs no new Docker mount; changing it means rebuilding the backend image.
- **Not in the model yet: confidence, attack stage, business impact.** Their data comes with Phase 4 (alert confidence, MITRE mapping, attack-chain stages) and with target tags. Each is listed as not available in [risk model](../risk-model.md), never scored with a made-up value.
- **Ongoing activity is 0 for run-based incidents** until continuous collection (Phase 4) adds evidence after an incident was opened.
- **The risk threshold is still read from the scenario** (D5, unchanged). Storing the threshold on each alert belongs to the rule changes in Phase 4.
- **No dashboard-wide risk trend chart.** The history table holds the data; the chart over all incidents is part of the Phase 8 frontend work. The per-incident trend is done.

## Phase 3 status

Done (1 December 2026), with tests. Design, audit and decisions: [PHASE3_RESPONSE_ENGINE_DESIGN.md](PHASE3_RESPONSE_ENGINE_DESIGN.md); user documentation: [response engine](../response-engine.md).

- `app/response/`:
  - an action catalog;
  - a response policy (approval, limits and recommendation rules; validated at start-up);
  - adapters behind one interface: ShopCloud rate limit, Docker test container;
  - the engine and the recommender.
- Plans with ordered actions and a derived status, and impact previews bound to a fingerprint.
- Approval: separation of duties for disruptive actions with an audited admin override, an optional second approver, expiry, and rejection reasons.
- The guard, resource locks, an execution limit, and `inconclusive` verification with re-verify. Explicit rollback restores the captured state and verifies it; cleanup and reset record a baseline check. Recovery at start-up.
- Risk: verified mitigation lowers risk, nothing else does; new trigger `response_rolled_back`.
- Migration 0006 (backfill of every existing response into a one-action plan), tested on PostgreSQL.
- API (`GET /responses`, recommendations, plans, reverify, rollback, policy); dashboard plan view, Response Center on one request, policy panel. All existing tests pass unchanged.

Changed from the design, and why:

- **No `response_jobs` table.** Approval stays synchronous (decision 2), so durability comes from the per-attempt rows and the start-up sweep, which marks an interrupted attempt and makes its action `inconclusive`. `?wait=false` runs the execution on a thread.
- **The admin override goes through `approve`.** It is recorded in `response_approvals` and in the `response.approved` audit row (`decision: overridden`), not as a separate endpoint or audit action. That keeps the existing API, scripts and audit-trail tests unchanged.
- **Re-verification is `POST /responses/{id}/reverify`**, because an existing test guarantees that `/responses/{id}/verify` does not exist.
- **A verification that fails keeps the status `failed`** (not a new `verification_failed`), so existing clients and tests read it as before.

## 14. Decisions needed before Phase 1

1. **Authentication in Phase 1** (recommended), or later? It is a prerequisite for meaningful approvals and for any AWS response.
2. **Continuous ingestion**: accept that CloudAttackLab moves from "run-scoped lab" toward "always collecting while a target is enabled" (opt-in per telemetry source)?
3. **Attacker container** for HTTP scenarios (distinct source IP, run marker), replacing in-process scripts on the backend's host network?
4. **New dependencies**: `cryptography` (Phase 1), `boto3` optional + `moto` dev (Phase 5), Vitest dev (Phase 8). Any objection?
5. **Push telemetry** (deferred V1.1): keep deferred until auth exists, then implement HMAC push for ShopCloud?
