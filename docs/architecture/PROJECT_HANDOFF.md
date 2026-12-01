# CloudAttackLab — project handoff

For a fresh session continuing the project. Written 1 December 2026, after Phases 1–3 were merged into `main` (PR #21, #22, #23) and **before Phase 4 started**. Everything here was checked against the repository, Git history and the running environment on that date. Where a fact could not be checked, it says so.

The detailed documents remain the source of truth. This page summarises them and points to them:
- [PHASE0_AUDIT_AND_ROADMAP.md](PHASE0_AUDIT_AND_ROADMAP.md): the audit, target architecture, roadmap, and a "Phase N status" section for each phase.
- [PHASE3_RESPONSE_ENGINE_DESIGN.md](PHASE3_RESPONSE_ENGINE_DESIGN.md): the Phase 3 audit and design, with its approved decisions.
- User docs in `docs/`, in particular [security-model.md](../security-model.md), [risk-model.md](../risk-model.md), [response-engine.md](../response-engine.md), [api-contract.md](../api-contract.md) and [architecture.md](../architecture.md).

## 1. Vision and objectives

CloudAttackLab is a **locally hosted** attack-simulation, detection, investigation and response platform for a lab: it runs scenarios against a deliberately simple target, collects telemetry, detects, correlates into incidents, scores risk, and recommends, approves, executes, verifies and rolls back responses.

**Priority order (from the original instructions):**
1. response engine;
2. risk engine;
3. detection and correlation;
4. AWS;
5. scenario library;
6. Kubernetes;
7. AI;
8. dashboard.

**Rules for every target:**
- AWS is only ever an *optional* target; the platform must run fully without it.
- Kubernetes and AI come later.
- A universal **Target Connector** system means a plain connection must never imply telemetry, scenarios or responses: every capability is verified.

**Implementation rules that have been followed every phase:**
- Never remove existing functionality or weaken tests.
- Never claim untested or placeholder work.
- Use migrations; never reset the database.
- Never put credentials in Git.
- Commit in reviewable units only after tests pass.
- **Never push or merge without the user's explicit approval.**
- **Work phase by phase, with an audit or design step first, then stop for approval.**

## 2. Architecture and technology stack

A modular monolith: one FastAPI process, one PostgreSQL, Docker Compose. There is no message broker and no extra services.

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI (`fastapi>=0.115`), SQLAlchemy 2.0, Alembic, Pydantic v2, psycopg 3, httpx, PyYAML, `cryptography` (Fernet). Version **0.6.0** |
| Database | PostgreSQL 16 (`postgres:16-alpine`), volume `cloudattacklab_pgdata` |
| Frontend | React 19, Vite 8, lucide-react; production build served by nginx on 127.0.0.1:5173, proxying `/api` to 127.0.0.1:8000 |
| Lab | Separate Compose project `cloudattacklab-lab` (`lab/docker-compose.lab.yml`): ShopCloud on 127.0.0.1:8081, `test_container` (alpine, no network), optional privileged Falco (profile `falco`). The backend drives it through the Docker socket |
| Standalone target | `shopcloud/docker-compose.yml`, project `shopcloud`, 127.0.0.1:8090, volume `shopcloud_shop-data`. Registered as a target through the connector |
| Monitoring (optional) | Profile `monitoring`: Loki 3100, Alloy 12345, Grafana 3000 |
| Network posture | Every port bound to 127.0.0.1. The backend and frontend use host networking (documented and accepted, D11) |

Data flow: scenario run → telemetry collected for the run window (Docker logs, Loki, Falco or the ShopCloud signed feed) → normalized events (schema 1.1) → detection (rules per run) → alerts → incidents (correlation) → risk assessment → response engine.

## 3. Repository structure

```
backend/app/
  main.py              app, routers, lifespan: start-up checks, risk model and response policy validation, response recovery sweep
  models.py            all ORM models
  config.py            settings from the environment
  auth/                login, sessions, CSRF, roles, users, CLI (bootstrap, create-user, reset-password)   [Phase 1]
  secret_store.py      Fernet encryption of target secrets                                               [Phase 1]
  connectors/          TargetConnector interface, shopcloud + http connectors, registry, capabilities     [Phase 1]
  targets/             registered targets: register, verify, telemetry, health, authorizations            [0.3 + Phase 1]
  lab_manager/         bundled lab: Docker Compose adapter, target client, URL guard, lab service
  scenario_engine/     scenario loading, runs, cleanup (service.py is large, D8)
  telemetry/           sources (docker, loki, container, integration feed), normalize, ingest
  detection/           rule loading and evaluation
  incidents/           correlation, timeline, risk entry point (incidents/risk.py)
  risk/                risk model YAML, assess(), RiskEngine, router                                        [Phase 2]
  response/            catalog, policy YAML, adapters, engine, plans, recommendations, router               [Phase 3]
  response_manager/    original request/approve/reject endpoints (wrapper over response/), revert, verification checks
  observability/, reports/, schemas/, audit.py, errors.py, startup.py
backend/alembic/versions/  0001 … 0006
backend/tests/         35 test files, 8 marked integration (real Docker lab)
frontend/src/          pages/, components/{domain,layout,ui}/, api.js, lib/
scenarios/             authentication_abuse, unauthorized_resource_access, suspicious_container_activity, benign_baseline (+ scripts/)
rules/                 repeated_failed_logins, repeated_access_denied, suspicious_container_process
shopcloud/             the target application (FastAPI + SQLite) and its tests
scripts/               setup, start, stop, status, reset, test, lib.sh, tests/ (script regression tests)
tools/, contracts/, monitoring/, lab/, mock_shopcloud/, evaluation/, docs/
```

## 4. Phase 0: audit and roadmap

Commit `da540cd`, merged with Phase 1. Document: [PHASE0_AUDIT_AND_ROADMAP.md](PHASE0_AUDIT_AND_ROADMAP.md), sections 1–14.

**Key debts found (section 10):**

| Id | Debt | Status |
|---|---|---|
| D1 | No authentication | Fixed in Phase 1 |
| D2 | Telemetry and detection only run per scenario run | Open; **Phase 4** |
| D3 | Runs matched to events by time, and every event has the Docker gateway as source IP | Open; Phase 4 (attacker container, run markers) |
| D4 | Hard-coded, synchronous responses | Fixed in Phase 3 |
| D5 | Detection rules coupled to scenarios; risk reads the scenario threshold | Open; Phase 4 |
| D6 | Plain-text target secrets | Fixed in Phase 1 |
| D7 | In-process background threads | Partly addressed: response attempts and a recovery sweep in Phase 3 |
| D8 | `scenario_engine/service.py` is too large | Open |
| D9 | No PostgreSQL migration tests, no CI, no frontend tests | PostgreSQL tests and `scripts/test.sh` added; **no CI, no frontend tests** |

**Roadmap (section 12):**

| Phase | Scope |
|---|---|
| 1 | Core |
| 2 | Risk |
| 3 | Response |
| 4 | Detection and correlation |
| 5 | AWS (optional) |
| 6 | Scenario library to 10–15 scenarios |
| 7 | Kubernetes and AI (optional) |
| 8 | Frontend and reporting |
| 9 | Release |

Critical path: 1 → 2 → 3 → 4 → 5.

**Section 14 decisions (approved):** auth in Phase 1, continuous ingestion as an opt-in direction, an attacker container for HTTP scenarios, and the dependencies `cryptography`, `boto3`/`moto` (Phase 5) and Vitest (Phase 8).

## 5. Phase 1: core architecture (PR #21, merge `de3dc69`)

Commits:
- `64aa691` backend
- `8a7b85b` scripts and Compose
- `e06b3e4` dashboard
- `1f2f5ce` docs
- `0baab32` authorization capability hardening
- `c12003a` docs and `reset.sh` warning
- `c6ef495` scripts: bundled lab vs registered targets, and the test.sh volume cleanup

**Implemented, tested and merged:**
- **Login and sessions**
  - scrypt passwords;
  - a 32-byte session token in the HttpOnly, SameSite=Strict `cal_session` cookie, stored only as a SHA-256 hash;
  - double-submit CSRF (`cal_csrf` cookie + `X-CSRF-Token` header);
  - lockout after 5 failures for 5 minutes;
  - sessions last `SESSION_TTL_HOURS` (12).
- **Roles:** `viewer` < `operator` < `approver` < `admin`, cumulative. A test fails if any endpoint other than health and login answers without a session. The audit actor is the logged-in user (`cli` for the CLI).
- **Encrypted target secrets:** Fernet, in the `target_secrets` table. The key is `CAL_SECRET_KEY` or the key file `/var/lib/cloudattacklab/secret.key` on the **`cloudattacklab_secrets`** volume.
- **Connectors**
  - `TargetConnector` interface (`connectors/base.py`);
  - `shopcloud` connector: HMAC handshake and signed telemetry feed;
  - `http` connector: health check only;
  - docker, log_source, aws and kubernetes are listed as not available.
- **Capabilities:** `connection`, `telemetry`, `scenario:<id>`, `response:<action>`, each supported, unverified or unsupported with a reason. Enforced on authorization, run start and response approval.
- **Event schema 1.1:** optional fields `target_id`, `provider`, `actor`, `action`, `outcome`, `cloud_account`, `region`, `synthetic`, `ingested_at`.
- **Migration 0004:** encrypted moving of secrets and a downgrade, tested on PostgreSQL.
- **Dashboard:** login page, role-aware buttons, connector-driven Target Management, users on Settings.
- **Scripts**
  - API login with a cookie jar;
  - the scripts act on the bundled lab, never a registered target's lab;
  - `stop.sh` finds containers by project label;
  - `test.sh --postgres` removes its anonymous volume;
  - 17 regression tests in `scripts/tests/`.

**Deferred from Phase 1, documented:**
- Continuous ingestion scheduler, moved to Phase 4 (it conflicts with matching events to runs).
- The bundled lab stays on the Lab Manager path, not behind a connector.
- No split of `scenario_engine/service.py`.
- No CI.
- `/docs` and `/openapi.json` are public on localhost.
- No idle session timeout.
- `CAL_ADMIN_PASSWORD` is visible in `docker inspect`.

## 6. Phase 2: risk engine (PR #22, merge `dff2a19`)

Commits:
- `06c3a3e` backend
- `3831b35` dashboard
- `0badb6a` docs

**Implemented, tested and merged:**
- **Model file:** `backend/app/risk/risk_model.yaml`, version **2.0**. Validated strictly; an invalid file stops start-up. Override with `RISK_MODEL_FILE`.
- **`assess(snapshot, model)`:** pure; the score is the sum of the listed factors, limited to 0–100. The factors:
  - severity (info 10, low 25, medium 40, high 60, critical 80);
  - events over the threshold (2 each, at most 20);
  - correlated alerts (5 each, at most 15);
  - **asset criticality** (−5 / 0 / +10 / +20; the bundled lab counts as medium);
  - **ongoing activity** (+10 for evidence after the incident opened, within 15 minutes);
  - verified response (−20).
- **Levels:** low 0–24, medium 25–49, high 50–74, critical 75–100.
- **Parity:** the default model reproduces the old heuristic exactly; tested over 100 combinations.
- **History:** `incident_risk_assessments` (migration **0005**); `incidents.risk_level`.
- **Triggers:**
  - `new_alert`;
  - `response_verified`;
  - `response_reverted`;
  - `manual` (operator, audited);
  - `model_changed` (admin, audited);
  - `migrated` (legacy rows);
  - Phase 3 added `response_rolled_back`.
- **API:**
  - `GET /risk/model`;
  - `GET /risk/summary`;
  - `GET /incidents/{id}/risk`;
  - `POST /incidents/{id}/risk/reassess` (operator);
  - `POST /risk/reassess` (admin).
- **Dashboard:** level badge, risk history with a trend line, Reassess, and a Risk model panel on Settings.

**Deferred, documented in risk-model.md and the roadmap:**
- Confidence, attack stage and business-impact factors (they need Phase 4 data or target tags).
- `ongoing_activity` is always 0 while telemetry is collected only during runs (Phase 4).
- The threshold is still read from the scenario (D5).
- No dashboard-wide risk trend (Phase 8).
- Risk model 2.1 (counting several mitigations) is undecided.

## 7. Phase 3: response engine (PR #23, merge `b32f2c3`)

Commits:
- `8e10333` design
- `5be7711` data model and migration
- `688d821` backend
- `9a78a12` dashboard
- `a425ff6` docs

**Approved decisions** (design section 12):
1. Separation of duties is on for disruptive actions, with an audited admin override.
2. `approve` stays synchronous (`?wait=false` optional).
3. ShopCloud changes are deferred.
4. No auto-execution.
5. Risk model 2.1 is decided separately.

**Implemented, tested and merged (`backend/app/response/`):**
- **Action catalog** (`catalog.py`):
  - `temporary_rate_limit` (adapter `shopcloud_rate_limit`; verified by `login_returns_429`);
  - `stop_container` (adapter `docker_test_container`; verified by `container_not_running`);
  - both are disruptive and reversible, with bounded parameters;
  - `isolate_container` is still not implemented.
- **Policy** (`response_policies.yaml`, version **1.0**):
  - 1 approver, 30-minute expiry, separation of duties for disruptive actions, `admin_override: true`;
  - at most 5 executions per incident per hour;
  - recommendation rules `brute_force_rate_limit` and `suspicious_process_stop`;
  - validated strictly at start-up.
- **Adapters** (`adapters.py`): one interface (`validate`, `capture_state`, `preview`, `execute`, `verify`, `rollback`, `verify_rollback`); no provider logic in the engine.
- **Engine** (`engine.py`)
  - plans with ordered actions; a plan's status is derived (`plans.py`);
  - previews bound to a SHA-256 fingerprint (`response_out_of_date`);
  - approvals, including override, optional second approver, expiry and rejection reasons;
  - the guard: lab running; for registered targets the authorization, URL policy, `is_lab` and capability; the execution limit; resource locks (`resource_busy`);
  - verification outcomes `passed`, `failed` or `inconclusive`, and `reverify`;
  - explicit rollback that restores the captured state and is verified before it counts;
  - a recovery sweep at start-up (`recover_interrupted`).
- **Recommendations** (`recommend.py`): the scenario's response plus policy rules, using the risk level; they explain themselves and never execute.
- **Revert:** cleanup and lab reset still mark responses `reverted`, now with a recorded baseline check (`response_manager/revert.py`).
- **Risk:** only `verified` lowers risk.
- **Migration 0006:** new tables and columns; every existing response is backfilled into a one-action plan with its status unchanged.
- **API:**
  - `GET /responses`;
  - recommendations (`GET` / `POST /incidents/{id}/recommendations`);
  - plans (create, get, submit, approve, reject, cancel);
  - `POST /responses/{id}/reverify`;
  - `POST /responses/{id}/rollback`;
  - `GET /response/policy`;
  - approve and reject accept an optional `{reason}`.
- **Dashboard:** plan view in the incident Response panel, dialogs that ask for a reason, a Response Center on a single request, and a Response policy panel.

**Changes from the design (recorded in the roadmap's "Phase 3 status"):**
- No `response_jobs` table (attempts + sweep instead).
- The override is recorded inside `approve` (no separate endpoint or audit action).
- The re-check endpoint is `/reverify`, because a test requires that `/verify` does not exist.
- A failed verification stays `failed`.

**Deferred:**
- ShopCloud `disable_test_account`, `revoke_sessions` and signed `/lab/*`, so `unauthorized_resource_access` has **no response** yet.
- No auto-execution.
- Risk model 2.1.
- Alert confidence (Phase 4).
- AWS adapters (Phase 5).
- Frontend tests (Phase 8).

## 8. Database schema and migrations

| Revision | Content |
|---|---|
| `0001` | labs, scenario_runs, events, alerts, alert_events, incidents, response_actions, audit_log, users |
| `0002` | scenario_runs.summary |
| `0003` | targets, target_authorizations (plain-text secrets at the time) |
| `0004` | Phase 1: user roles and lockout, user_sessions, target columns, target_secrets (encrypted move of the secrets, plain-text columns dropped), target_capabilities, telemetry_sources, event 1.1 columns |
| `0005` | Phase 2: incidents.risk_level, incident_risk_assessments (backfill of `legacy` rows) |
| `0006` | Phase 3: response_plans, response_recommendations, response_approvals, response_attempts, response_resource_locks, and the new response_actions columns (backfill of one-action plans) |

Notes:
- Migrations **0004–0006 are tested on PostgreSQL** in `backend/tests/test_migrations_postgres.py`: upgrade, data moves, parity with the models, downgrade, upgrade again.
- **Run migrations only inside the backend container.** The container runs `alembic upgrade head`, then `python -m app.auth.cli bootstrap`, then uvicorn. Migration 0004 needs the same secret key as the backend; running Alembic from a local virtual environment creates a different key in `.secrets/`.

## 9. APIs, connectors, security and RBAC

- **API:** everything is under `/api/v1`, documented in [api-contract.md](../api-contract.md); [response-engine.md](../response-engine.md#api) and [risk-model.md](../risk-model.md#api) cover their own endpoints. Only `GET /health` and `POST /auth/login` are public.
- **Roles:**
  - `viewer`: read everything;
  - `operator`: labs, runs, cleanup, request responses, recommendations and plans, close incidents, target health, revoke authorizations, risk reassess, response reverify;
  - `approver`: approve and reject responses and plans, roll back;
  - `admin`: targets (register, verify, authorize), users, reassess all risk, the separation-of-duties override.
- **Target safety:**
  - URL policy: an IP address or localhost only, CIDR allow-list `127.0.0.0/8`, port allow-list `8090`;
  - never metadata or link-local addresses, never the platform's own ports;
  - the address is pinned at registration and re-checked before each request;
  - no redirects, and a 2 MB response cap;
  - the ShopCloud integration uses HMAC-signed requests and responses with nonces and a ±60 s clock skew;
  - registering a target allows nothing by itself: experiments need an explicit, time-boxed authorization by an admin, with a run budget.
- **Lab safety** ([safety.md](../safety.md), controls 1–9):
  - lab-only targets, bounded parameters, fixed commands;
  - mandatory approval;
  - `stop_container` only acts on the container named in the evidence, carrying the test-target label and the lab project label;
  - cleanup, the audit log, and no secrets in logs.

## 10. Local development environment

- **Machine:** Windows 11. Docker runs **only inside WSL 2 Ubuntu**; there is no Docker Desktop.
  - Run commands from PowerShell as `wsl -d Ubuntu -- bash -lc "cd '/mnt/d/Projects/Cloud Labs Project/cloudattacklab-week1' && …"`.
  - `wsl -- bash -c '…'` expands `$VAR` in the outer shell, so for anything with variables, write a script file and run it with `wsl -d Ubuntu -- bash /mnt/c/…/script.sh`.
- **WSL shuts down when idle, and that stops every container.** It happened twice on 1 December. Before any Docker work, start a keep-alive: `Start-Process -WindowStyle Hidden wsl -ArgumentList '-d','Ubuntu','--','sleep','10800'`.
- **Python:** virtual environment `~/.venvs/cloudattacklab` inside WSL (Python 3.14).
- **Git:** use the **Windows** Git (`core.autocrlf=true`). Git inside WSL shows false changes on every file. Several repository files have CRLF endings; scripts that use `sed` on them must strip `\r` first. That once nearly pointed a test copy of the lab compose file at the real lab.
- **Setup and daily use:**
  - first time: `scripts/setup.sh`. It creates `.env` with random passwords and `CAL_ADMIN_*`, builds, starts and creates the `default` lab;
  - daily: `scripts/start.sh [--lab] [--monitoring] [--build]`, `scripts/status.sh`, `scripts/stop.sh`;
  - `scripts/reset.sh` deletes **both** volumes, the database and the secrets key, after you type `delete`.
- **The user's `.env`** contains only `TELEMETRY_SOURCE=docker`, `GF_SECURITY_ADMIN_PASSWORD`, `CAL_ADMIN_USERNAME` and `CAL_ADMIN_PASSWORD`. Everything else uses defaults: the database password and `LAB_CONTROL_TOKEN` are the published defaults, which the backend warns about. Never print or commit the values.
- **Other projects:** the WSL Docker also runs unrelated projects (`labshock-*`, `smartlock-*`, `grfics` images). Leave them alone.

## 11. Testing

```bash
scripts/test.sh                 # backend unit/API, script tests, ShopCloud, frontend lint + build
scripts/test.sh --postgres      # also the migration tests on a throwaway PostgreSQL (container and anonymous volume removed)
scripts/test.sh --integration   # also the 8 Docker integration tests — they recreate the lab
PYTHON=~/.venvs/cloudattacklab/bin/python   # set this when running inside WSL
```

**Results verified on the Phase 3 branch (1 December 2026; identical in content to `main` `b32f2c3`):**

| Suite | Result |
|---|---|
| Backend | 548 passed (with `--postgres`), 8 deselected |
| Script tests | 17 passed |
| ShopCloud | 43 passed |
| Frontend | lint clean, build OK |
| Docker integration (all 8, including Falco and Loki) | 8 passed |

**How the integration tests were run safely.** The integration tests act on the lab project named in the compose file. They were run in an **isolated clone** (`~/cal-itest`) with the projects renamed to `calitest` and `calitest-lab` and the lab on port 18081, with Docker snapshots before and after and a cleanup that refuses any other project name. Never run them against the real `cloudattacklab-lab` without the user's approval.

**Browser checks** used throwaway stacks on other ports: PostgreSQL 55433, backend 18000, the built frontend through a small proxy on 5175, and an isolated lab on 18082.

## 12. Limitations and deferred work

Details are in [known-limitations.md](../known-limitations.md).

**Detection and telemetry (Phase 4):**
- Detection runs once, at the end of each run, against the scenario's own rule.
- Events are matched to a run by time window.
- Every source IP is the Docker gateway.
- No continuous collection.
- No alert confidence, MITRE mapping, sequence rules, fingerprint deduplication or attack-chain stages.

**Not implemented yet:**
- **Responses:**
  - no response for `unauthorized_resource_access`;
  - `isolate_container` is not implemented;
  - no auto-execution.
- **Telemetry:** `target_id` is never filled on events.
- **Targets:**
  - no deletion or renaming of targets;
  - registered-target URL and port policies come from the backend's defaults.
- **Engineering:** no CI and no frontend tests.
- **Phases 5 and later:** AWS, Kubernetes and AI are all not started.

**Security notes:**
- passwords only, no second factor;
- the admin password is visible in the container environment;
- `/docs` is public on localhost;
- the encryption key lives on the same machine as the database;
- the published default credentials are still in use in this environment.

## 13. Important decisions and why

| Decision | Reason |
|---|---|
| Modular monolith, no broker | Local lab; keep it simple; add internal boundaries instead |
| Connectors with capabilities from verified facts | A connection must never imply telemetry, scenarios or responses |
| Secrets in a separate encrypted table; the key in its own volume | Debt D6; key and database are backed up and lost separately |
| Continuous ingestion moved to Phase 4 | Collecting outside runs before detection is continuous would break each run's own detection (deduplication against the run's events) |
| Risk and response rules as versioned YAML in the image | Reviewed like code; a version is recorded on each assessment, plan and recommendation; changing one needs a backend rebuild |
| Default risk model reproduces the old scores | Existing scores stay comparable; the tests asserting them stay unchanged |
| Separation of duties plus an audited admin override | A real control that still works in a one-person lab |
| Synchronous approve, attempts plus a start-up sweep instead of jobs | Compatibility, and durability without a worker |
| Outcomes never assumed (`inconclusive`, verified rollback) | Honest reporting; failed mitigation never lowers risk |
| Every migration additive, backfilled, tested on PostgreSQL | Never reset the user's data |
| Isolated copies for Docker tests | The user's real lab and data must never be touched by tests |

## 14. Git state (checked 1 December 2026)

| Item | State |
|---|---|
| Current branch | `main` |
| HEAD | `b32f2c3` "Merge pull request #23 from SaiyamKamate/phase-3-response-engine" (content identical to `a425ff6`) |
| Remote | `origin` = `https://github.com/SaiyamKamate/CloudAttackLabs.git`; `main` equals `origin/main` (0 ahead, 0 behind) |
| Working tree | Clean before this file was written. **This file is the only uncommitted change, and it is not committed** |
| Remote branches | `main`, `phase-1-core-architecture`, `phase-2-risk-engine`, `phase-3-response-engine`, `presentation-integration`, `productization-and-setup` |
| Merges | PR #21 `de3dc69` (Phase 0 + 1), PR #22 `dff2a19` (Phase 2), PR #23 `b32f2c3` (Phase 3) |
| GitHub CLI | Not installed: the user opens PRs in the browser from a description written by the assistant |

## 15. Database and containers (read-only check, 1 December 2026)

| Item | State |
|---|---|
| Alembic | **`0006`** (head) in the development database |
| Running and healthy | `cloudattacklab-postgres-1`, `cloudattacklab-backend-1` (image built from `a425ff6`, same content as `main`), `cloudattacklab-frontend-1`, `shopcloud-shopcloud-standalone-1` |
| Stopped since a WSL restart | Lab containers `cloudattacklab-lab-shopcloud-1` and `cloudattacklab-lab-test_container-1`; start them from Labs & Environments when needed. Monitoring (loki, alloy, grafana) and lab Falco have been stopped for about 11–12 days |
| Volumes | `cloudattacklab_pgdata`, `cloudattacklab_secrets`, `shopcloud_shop-data` |

**Data after Phase 3:**
- 84 incidents and 44 responses: 42 reverted, 1 verified, 1 rejected; each response is a one-action plan.
- The one still-`verified` `temporary_rate_limit` (from 20 November, incident `9a49763f…`) **holds the rate-limit lock** of its lab. A new rate limit there is refused as `resource_busy` until that response is cleaned up or the lab is reset. It cannot be rolled back, because its prior state was never captured.
- 1 registered target, `shopcloud-demo` (standalone ShopCloud 1.2.0); its secrets decrypt.
- The admin user is `admin`.
- 15 open incidents, all reassessed with risk model 2.0.

## 16. Backups and recovery

**Backups:** taken before every migration, each verified by restoring it (the dump, the volume copy, and the backed-up key decrypting the backed-up secrets). They are in WSL `~/cal-backups/` (`\\wsl$\Ubuntu\home\sam\cal-backups\`):

| Folder | Taken before | Contents |
|---|---|---|
| `phase1-20261130-132020` | 0004 | dump, pgdata and shop-data tarballs, both `.env` files, the post-migration secrets volume, **RESTORE.txt** |
| `phase2-20261130-170249` | 0005 | dump, pgdata, secrets and shop-data tarballs, both `.env` files, pre-migration score fingerprints |
| `phase3-20261201-142234` | 0006 | the same, plus response fingerprints before migration |

**Rollback images:** `cloudattacklab-backend` and `cloudattacklab-frontend` tagged `:pre-phase1`, `:pre-phase2` and `:pre-phase3`; `cloudattacklab-lab-shopcloud` and `shopcloud-shopcloud-standalone` tagged `:pre-phase1`.

**Recovery:**
- Restore the dump of the right phase. The steps are in `phase1-…/RESTORE.txt`: `docker compose down` (**never `-v`**), drop and recreate the database, `pg_restore`.
- Restore the **matching secrets volume as well**: without its key, the target secrets cannot be decrypted.
- Then run the matching code or image.
- Never set or change `CAL_SECRET_KEY` once secrets are stored.

## 17. Next milestone: Phase 4 audit and design only

Phase 4 has **not started**. No Phase 4 code, branch or design exists. The user will give the Phase 4 task and audit prompt. Until then, do nothing for Phase 4.

When it is given, the expected shape, following every previous phase, is:
1. Confirm the real repository state (branch, commit, tree, migration).
2. Audit the existing detection, telemetry and correlation code, models, API, frontend, tests and docs; say what exists, what can be reused, what needs refactoring and what is missing.
3. Write one design document in `docs/architecture/`, then **stop for approval**. No code, migrations or branch until approved.

The roadmap's Phase 4 scope, for orientation only (sections 11.3 and 12):
- Rule v2: MITRE mapping, confidence, `signature` and `sequence` kinds, versions.
- Continuous detection (with the ingestion scheduler moved here from Phase 1).
- Fingerprint deduplication of alerts.
- Correlation across runs, and attack-chain stages.
- A coverage API and page.
- An attacker container and run markers, which fix the time-window matching and the single source IP (D3).
- Migration 0007.
- It also unlocks the deferred Phase 2 factors (confidence, attack stage) and Phase 3 alert confidence.

How to work, as in every phase:
- Back up and test-restore before any migration of the user's database.
- Run Docker tests only in isolated copies.
- Commit in reviewable units after the tests pass.
- Never push or merge without explicit approval.
