# CLAUDE.md: CloudAttackLab project context

Onboarding file for developers and for Claude Code. Written 14 December 2026 against commit `beb76b3` on `main`, from the code, with the docs as a second source. **If this file and the code disagree, the code is right**: fix this file.

It summarises and links; details live in [README.md](README.md) and [docs/](docs/).

**Five things to know first**

1. It is a **local attack-simulation lab**: run a controlled attack against your own target, collect the evidence, detect, investigate, respond, verify, roll back.
2. **Detection is not real time.** Rules run once, after a run's script has finished. Never describe it as live or streaming.
3. **Nothing changes a target without a person's approval.** Do not weaken this.
4. The **AWS IAM lab has never been run in real AWS**. It is tested with simulated and stubbed AWS only.
5. Commands run **inside Ubuntu (WSL 2)**. Docker does not need to exist on the Windows side.

Contents: [A Overview](#a-project-overview) · [B Stack](#b-technology-stack) · [C Architecture](#c-architecture) · [D Repository](#d-repository-structure) · [E Setup](#e-local-development-setup) · [F Features](#f-feature-documentation) · [G Scenarios](#g-attack-scenarios) · [H Safety](#h-security-and-safety-rules) · [I Testing](#i-testing-and-validation) · [J Status](#j-current-project-status) · [K Guidelines for Claude](#k-development-guidelines-for-claude)

---

## A. Project overview

**What it is.** A locally hosted platform that runs small, bounded attack scenarios against a deliberately simple target (the ShopCloud demo shop, or a test container), then shows the whole defensive story: telemetry, alert, incident, risk score, approved response, verification, rollback and report.

**Problem it solves.** Security learners and teams rarely get to see the full chain from "an attack happened" to "the fix was proven to work" in one safe, repeatable place. CloudAttackLab makes each step visible and backed by stored evidence.

**Objectives**
- Repeatable, safe experiments on systems you control.
- Explainable results: every alert links to its events, every risk point has a reason, every response records what was sent and what came back.
- Human-approved responses that are verified, and reversible.

**High-level workflow**

```
lab running ─► run a scenario ─► collect telemetry ─► normalize to events ─► detection rules
   (or an authorized target)                                                      │
report ◄─ rollback / cleanup ◄─ verify ◄─ execute ◄─ approve ◄─ incident + risk ◄─ alert
```

**How it differs**

| | CloudAttackLab | CTF lab | Vulnerability scanner |
|---|---|---|---|
| Goal | Show detection and response to a known, controlled activity | A player finds and exploits a flaw | Find unknown weaknesses |
| Who attacks | A fixed, bounded script | The player | Scan engine with many probes |
| Output | Events, alert, incident, risk, verified response, report | A flag | A list of findings |
| Targets | Only the bundled lab, or a registered and authorized lab target | The challenge box | Whatever it is pointed at |

It does **not** discover vulnerabilities, exploit arbitrary systems, or monitor production.

## B. Technology stack

Versions come from the repository's own files. A `>=` or `^` is the declared range, not the exact installed version.

| Layer | Technology | Where declared |
|---|---|---|
| Backend | Python 3.12 (`python:3.12-slim`), FastAPI >=0.115, Uvicorn >=0.30, Pydantic >=2.7, SQLAlchemy >=2.0, Alembic >=1.13, psycopg 3 >=3.2, httpx >=0.27, PyYAML >=6.0, cryptography >=43; API version `0.6.0` | [backend/requirements.txt](backend/requirements.txt), [backend/Dockerfile](backend/Dockerfile), `backend/app/main.py` |
| Optional AWS | boto3 / botocore 1.44.22, installed only with build arg `WITH_AWS=true` | [backend/requirements-aws.txt](backend/requirements-aws.txt) |
| Database | PostgreSQL 16 (`postgres:16-alpine`) | [docker-compose.yml](docker-compose.yml) |
| Frontend | React ^19.3.1 (plain JSX, no TypeScript), Vite ^8.3.6, lucide-react ^0.469.0, ESLint ^10.14.0; built on Node 22, served by nginx 1.27 | [frontend/package.json](frontend/package.json), [frontend/Dockerfile](frontend/Dockerfile) |
| Demo target | ShopCloud: FastAPI 0.162.6, Uvicorn 0.54.0, SQLite | [shopcloud/](shopcloud/) |
| Optional monitoring | Loki 3.7.8, Alloy v1.20.0, Grafana 13.2.2 (Compose profile `monitoring`) | [docker-compose.yml](docker-compose.yml) |
| Optional runtime telemetry | Falco, modern eBPF, privileged (Compose profile `falco`) | [lab/](lab/) |
| Tests | pytest >=8.0 (backend); Node's built-in `node --test` (frontend) | [pytest.ini](pytest.ini) |

There is **no** message broker, Redis, Celery, Kubernetes, Prometheus, machine learning, AI service or CI configuration (no `.github/`).

## C. Architecture

A modular monolith: one FastAPI process, one PostgreSQL database, Docker Compose. Full version: [docs/architecture.md](docs/architecture.md).

```
Browser ─► nginx/Vite :5173 ── /api ─► FastAPI :8000 ─► PostgreSQL :5432
                                          │
              ┌───────────────────────────┼──────────────────────────────┐
              ▼ Docker socket             ▼ HTTP (loopback only)         ▼ opt-in, off by default
   bundled lab (own Compose project)   registered targets             AWS IAM lab
   ShopCloud :8081, test container,    e.g. standalone ShopCloud      (CloudTrail + one IAM role)
   optional Falco                      :8090, or a tunnel to EC2
```

**Communication**
- The browser only talks to one origin. `/api/v1` is proxied to the backend by nginx ([frontend/nginx.conf](frontend/nginx.conf)) or by Vite in development ([frontend/vite.config.js](frontend/vite.config.js)).
- Backend and frontend containers use `network_mode: host`; every published port binds to `127.0.0.1`.
- The backend controls the lab through the mounted Docker socket, using fixed commands only (`backend/app/lab_manager/docker_adapter.py`).
- The bundled lab is a separate Compose project, `cloudattacklab-lab` ([lab/docker-compose.lab.yml](lab/docker-compose.lab.yml)). The Lab Manager starts it; do not start it by hand.

**From telemetry to incident**

| Step | Code |
|---|---|
| Run orchestration (pre-flight, background thread, collection, cleanup) | `backend/app/scenario_engine/service.py` |
| Run the script (subprocess, or a restricted in-process handle) | `scenario_engine/runner.py` |
| Telemetry sources: Docker logs/events, Loki, ShopCloud's signed feed, CloudTrail | `telemetry/source.py`, `container.py`, `loki.py`, `integration.py`, `cloudtrail.py` |
| Normalize, de-duplicate and store events | `telemetry/normalize.py`, `telemetry/ingest.py`, `schemas/event.py` |
| Evaluate rules once over the run's events | `detection/engine.py`, `detection/rules.py`, [rules/](rules/) |
| Correlate alerts into an incident | `incidents/service.py` |
| Score and explain risk | `risk/` with `risk_model.yaml` |
| Timeline and report | `incidents/timeline.py`, `reports/service.py` |

**Response lifecycle** (`backend/app/response/`, [docs/response-engine.md](docs/response-engine.md))

```
recommend ─► plan ─► preview + pending_approval ─► approve ─► guard ─► execute ─► verify
                          │ reject / expire                     │ refuse            │
                          ▼                                     ▼                   ▼
                       nothing ran                        nothing ran    verified | failed | inconclusive
                                                                            │
                                       rollback (restore, then verify) or cleanup (revert)
```

- The approval is bound to a **fingerprint** of the action, parameters and target that the approver saw.
- `executed` is not `verified`. `rolled_back` is set only after the result was checked.
- `response/` is the current engine. `response_manager/` holds the older one-click API plus shared revert and verification code. Both are in use.

## D. Repository structure

```
backend/app/        the platform (packages listed below)
backend/alembic/    database migrations, versions 0001 to 0007
backend/tests/      backend unit, API, integration and migration tests
backend/scripts/    schema export; AWS IAM template export and simulation plan
frontend/src/       dashboard: pages/, components/{domain,layout,ui}/, lib/, styles/, api.js
scenarios/          scenario definitions (YAML); scenarios/scripts/ holds their code
rules/              detection rules (YAML)
shopcloud/          the demo shop (also runs standalone on :8090); own tests
mock_shopcloud/     an older fake ShopCloud
lab/                bundled lab Compose file, Falco rules, AWS IAM JSON templates
monitoring/         Alloy config and Grafana provisioning
contracts/          generated JSON schemas (event, scenario)
scripts/            setup, start, stop, status, test, reset (bash, run in WSL)
tools/              evaluation, demo driver, evidence checker, ShopCloud interface checker
docs/               user and developer docs; docs/architecture/ has design and roadmap
evaluation/, evidence/, docs/evidence/, docs/demos/   recorded results: do not edit
```

**Where to make a change**

| You want to change | Go to |
|---|---|
| An API endpoint | the package's `router.py` and `api_schemas.py` in `backend/app/`; registered in `backend/app/main.py`; document in [docs/api-contract.md](docs/api-contract.md) |
| A table or column | `backend/app/models.py` **and** a new file in `backend/alembic/versions/` |
| Login, roles, users | `backend/app/auth/` |
| Lab start, stop, reset | `backend/app/lab_manager/` |
| Target registration, URL policy | `backend/app/targets/`, `backend/app/connectors/` |
| A scenario | `scenarios/<id>.yaml`, `scenarios/scripts/<id>.py`; guide: [docs/adding-a-scenario.md](docs/adding-a-scenario.md) |
| A detection rule | `rules/<rule_id>.yaml` (file name must equal the rule id) |
| A new event type | `backend/app/schemas/event.py`, `telemetry/normalize.py`, then run `backend/scripts/export_schemas.py` |
| A response action | `schemas/scenario.py` (`ResponseActionType`), `response/catalog.py`, `response/adapters.py`, `response_manager/verification.py`, `response_manager/revert.py`, and its wording in `frontend/src/lib/describe.js` |
| Approval policy | `backend/app/response/response_policies.yaml` (baked into the image) |
| Risk points | `backend/app/risk/risk_model.yaml` (baked into the image) |
| Backend settings | `backend/app/config.py`, then `.env.example` **and** the `environment:` block in `docker-compose.yml` |
| A dashboard page | `frontend/src/pages/`, `PAGES` in `App.jsx`, navigation in `lib/nav.js` |
| A backend call from the UI | `frontend/src/api.js` (the only file that calls `fetch`) |
| Plain-language wording | `frontend/src/lib/describe.js`, tested by `describe.test.js` |
| Colours and theme | `frontend/src/styles/tokens.css`, `frontend/src/lib/theme.js` |
| AWS IAM lab | `backend/app/cloud_lab/`, `response/aws_adapter.py`, `lab/aws-iam/` |

`rules/` and `scenarios/` are mounted read-only into the backend. Everything in `backend/app` and `frontend/src` is baked into the images, so rebuild after a change.

## E. Local development setup

Full guide: [docs/install.md](docs/install.md). Only **Windows 11 with Docker Engine inside Ubuntu on WSL 2** has been tested. Docker Desktop, native Linux and macOS are untested.

**Prerequisites**
- WSL 2 with Ubuntu; Docker Engine and the Compose v2 plugin installed inside Ubuntu; `curl` and `python3`.
- 16 GB RAM recommended. Free ports: 5173, 8000, 5432, 8081 (and 3000, 3100, 12345 for monitoring).
- For frontend development: Node.js 22 or newer.

**First run** (in an Ubuntu terminal)

```bash
git clone https://github.com/SaiyamKamate/CloudAttackLabs.git
cd CloudAttackLabs
scripts/setup.sh
```

`setup.sh` creates `.env` from [.env.example](.env.example) with random secrets if there is none, builds and starts everything, and creates a lab named `default`. It is safe to run again. Then open <http://127.0.0.1:5173> and log in as `CAL_ADMIN_USERNAME` with `CAL_ADMIN_PASSWORD` from your own `.env`.

A clone starts with an **empty database**: the original developer's runs, users, targets and `.env` are not in Git. You create your own.

**Environment settings** (names only; meanings are in `.env.example`)

| Setting | Note |
|---|---|
| `POSTGRES_PASSWORD` | Set before the first start; the database keeps its first password |
| `LAB_CONTROL_TOKEN` | Shared by the backend and the lab's ShopCloud |
| `CAL_ADMIN_USERNAME`, `CAL_ADMIN_PASSWORD` | Used once, to create the first admin when there are no users. The scripts also log in with them |
| `CAL_SECRET_KEY` | Leave empty to use the key file in the `secrets` volume. Never change it once targets are registered |
| `TELEMETRY_SOURCE` | `docker` (default) or `loki`. There is no fallback between them |
| `FALCO_ENABLED` | `false` by default |
| `GF_SECURITY_ADMIN_PASSWORD` | Needed only for monitoring |
| `AWS_*` | Only read through `docker-compose.aws.yml`; off by default |

A setting works only if `docker-compose.yml` passes it to the container. These are read by `config.py` but are **not passed through**, so putting them in `.env` does nothing today: `SESSION_TTL_HOURS`, `LOKI_SETTLE_*`, `TARGET_ALLOWED_CIDRS`, `TARGET_ALLOWED_PORTS`, `TARGET_AUTHORIZATION_MAX_MINUTES`.

**Everyday commands** (Ubuntu, repository root)

| Goal | Command |
|---|---|
| Start | `scripts/start.sh` (add `--lab`, `--monitoring`, or `--build` after code changes) |
| Status | `scripts/status.sh` |
| Stop, keeping all data | `scripts/stop.sh` |
| Rebuild one service | `docker compose up -d --build backend` (or `frontend`) |
| Logs | `docker compose logs --tail=80 backend` |
| API documentation | <http://127.0.0.1:8000/docs> (FastAPI default) |
| Manage users | `docker compose exec backend python -m app.auth.cli --help` |

> **These delete data:** `scripts/reset.sh` and `docker compose down -v` remove the database **and** the encryption key. Never run them unless the user explicitly asks.

**Migrations**
- They run **automatically** at every backend start (`alembic upgrade head` in [backend/Dockerfile](backend/Dockerfile)). Starting a newer backend therefore upgrades your database.
- Show the current version: `docker compose exec backend alembic current`.
- The head is `0007`. `0008` is reserved for the Phase 4 design.

**Frontend with hot reload**

```bash
docker compose stop frontend     # it uses the same port
cd frontend
npm ci
npm run dev                      # http://localhost:5173, forwards /api to :8000
```

**Python environment for tests** (not needed to run the platform)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt
```

**Troubleshooting** (more in [docs/troubleshooting.md](docs/troubleshooting.md))

| Symptom | Cause and fix |
|---|---|
| `docker: command not found` in PowerShell | Use the Ubuntu terminal |
| Everything stopped by itself | WSL shuts down when idle. Keep an Ubuntu window open, then `scripts/start.sh --lab` |
| The lab says "running" but is not | Open the Lab page; it corrects the stored status. Then Start |
| Login fails although `.env` has a password | `.env` only creates the *first* admin. Use `python -m app.auth.cli reset-password <name>` in the backend container |
| ShopCloud logins get 429 | A rate-limit response is still applied. Run Cleanup or roll it back |
| `target_url_refused` | `SHOPCLOUD_URL` must stay `http://127.0.0.1:8081` |
| New backend or UI code has no effect | Rebuild the image |
| `run_in_progress` after a backend restart | A known limitation: an interrupted run stays active. See the troubleshooting page |

## F. Feature documentation

Every feature here is **implemented** unless marked otherwise. API prefix: `/api/v1`. Full reference: [docs/api-contract.md](docs/api-contract.md). How to use the dashboard: [docs/user-guide.md](docs/user-guide.md).

### Authentication and authorization
`backend/app/auth/`, [docs/security-model.md](docs/security-model.md)
- Local username and password (scrypt), session cookie `cal_session`, CSRF cookie `cal_csrf` sent back in `X-CSRF-Token`. Accounts lock for a while after repeated failures.
- Under `/api/v1`, only `GET /health` and `POST /auth/login` are public. FastAPI's `/docs` and `/openapi.json` are also open; they describe the API but hold no data.
- Roles, each including the one before: `viewer` (read), `operator` (run scenarios, manage labs, request responses, close incidents), `approver` (approve, reject, roll back), `admin` (targets, users, overrides).
- The backend enforces roles; the UI only hides buttons.
- Not implemented: second factor, SSO, password-reset email.

### Lab management
`backend/app/lab_manager/`, `LabPage.jsx`
- Create, start, stop, reset and read labs (`/labs`). Only one bundled lab can run at a time, with one run per lab.
- Docker Compose is the only adapter. `LabAdapter` is an interface others could implement; none exists.

### Target registration and authorization
`backend/app/targets/`, `backend/app/connectors/`, `TargetsPage.jsx`
- Order: **register** (sends nothing) → **verify connection** → **verify telemetry** → **authorize** → run.
- An authorization names the scenarios, has an expiry (60 minutes at most by default) and a run budget. Registering is not permission to attack.
- Connectors: ShopCloud (HMAC-signed handshake and event feed) and plain HTTP (**health check only**: no telemetry, scenarios or responses).
- Capabilities are derived from what was verified, never assumed (`connectors/capabilities.py`).
- Integration keys and control tokens are encrypted in the database (`secret_store.py`) and never returned by the API.

### Scenario execution
`backend/app/scenario_engine/`, `ScenariosPage.jsx`, `RunsPage.jsx`
- Types: `application`, `container`, `observation`, `cloud`.
- Flow: checks and pre-flight → background run → telemetry → detection → post-run check → result.
- Run status: `pending`, `running`, then `completed`, `incomplete` (script finished but evidence is missing), `failed`, or `cleaned_up`.
- There is no `GET /runs`. The dashboard rebuilds the list from the audit log (`frontend/src/lib/data.js`).

### Telemetry collection
`backend/app/telemetry/`
- Collected **only during a run**. Outside a run nothing is collected or checked.
- Sources: ShopCloud logs (through Docker or Loki), Docker events and optional Falco alerts for the test container, the signed feed for registered targets, CloudTrail for the AWS lab.
- If a source cannot be read, the run fails. It never falls back to another source or invents data.

### Event normalization
`schemas/event.py` (schema version 1.3)
- Each raw record becomes one `NormalizedEvent`; the original is kept in `raw`, with a `raw_event_reference`.
- Events are matched to a run **by time window**, so other traffic to ShopCloud during a run is included.
- In the bundled lab every `source_ip` is the Docker gateway address, so clients cannot be told apart.

### Detection rules
`backend/app/detection/`, [rules/](rules/)

| Rule | Matches | Grouped by | Severity |
|---|---|---|---|
| `repeated_failed_logins` | `authentication_failure` | source IP | medium |
| `repeated_access_denied` | `authorization_denied` with status 403 | username + path | medium |
| `suspicious_container_process` | `suspicious_process` in the test container | resource | high |
| `http_method_abuse` | `method_not_allowed` (405) for PUT, PATCH, DELETE | source IP + path | medium |
| `suspicious_iam_policy_change` | successful `iam_policy_changed` | actor + resource | high |

- A rule counts matching events per group in a sliding window. The **threshold and window come from the scenario file**.
- An attack run is checked against its own rule; an observation run against every non-cloud rule.

### Correlation and incidents
`backend/app/incidents/`, `IncidentsPage.jsx`
- Alerts join an incident only within the **same run**, when they share a resource and a source IP or username. No correlation across runs or targets.
- An incident has alerts, evidence, a timeline, risk history and responses. Status is `open` or `closed`. Closing is refused while a response is waiting or in progress.

### Risk scoring
`backend/app/risk/`, [docs/risk-model.md](docs/risk-model.md)
- A 0 to 100 sum of explained factors (model 2.0): alert severity, events over the threshold, correlated alerts, asset criticality, ongoing activity, and minus 20 for a verified response still in effect.
- Levels: low 0, medium 25, high 50, critical 75.
- **Alert severity and incident risk level are different things.** A medium alert can belong to a high-risk incident.
- "Ongoing activity" is always 0 today, because telemetry is collected only during runs.

### Response approval
`response/engine.py`, `response/policy.py`, `response_policies.yaml`
- Every response needs at least one approval; a scenario or policy file cannot switch this off.
- All current actions are disruptive, so the requester cannot approve their own request. An `admin` may override with a recorded reason, **except** for the AWS quarantine, which needs strict separation.
- A request expires after 30 minutes. At most 5 executions per incident per hour.

### Automated defensive responses
"Automated" means the platform performs the change **after** a person approves it. Nothing runs by itself.

| Action | Effect | Verified by | Rollback |
|---|---|---|---|
| `temporary_rate_limit` | Limits ShopCloud logins | Follow-up logins get 429 | Restores the captured setting |
| `suspend_test_account` | Suspends one lab test account | A login gets 403 `account_disabled` | Enables it again |
| `stop_container` | Stops the lab's test container | Container is not running | Starts the same container |
| `quarantine_iam_role` | Attaches `AWSDenyAll` to the one lab role | Policy read back, probes denied | Ends at the **baseline**, not the state before. **Never run in real AWS** |

`isolate_container` is accepted in a scenario file but **not implemented** (409 `action_not_supported`).

### Verification and rollback
- Verification outcomes: `verified`, `failed`, or `inconclusive` (could not tell; verify again).
- Rollback needs an approver and a reason, and is verified too. Cleanup and lab reset mark a response `reverted`.
- After a crash, an interrupted attempt becomes `inconclusive`; it is never assumed to have worked.

### Reports and dashboards
- Run reports: `GET /runs/{id}/report`, shown in `ReportPage.jsx`, downloadable as JSON. **PDF and CSV export are not implemented.**
- Dashboard pages: Overview, Labs & Environments, Target Management, Attack Scenarios, Experiment Runs, Events & Telemetry, Detection & Alerts, Incidents, Response Center, Reports & Analytics, Settings. Light and dark themes.
- **The AWS IAM lab has no dashboard page.** Its authorizations and runs are API only; the dashboard can display a quarantine response.
- Grafana (optional) shows lab logs through Loki.
- Every important action is written to the audit log (`/audit`).

## G. Attack scenarios

Definitions: [scenarios/](scenarios/). Code: [scenarios/scripts/](scenarios/scripts/). All are fixed and bounded.

### 1. `authentication_abuse`: repeated failed logins
- **Purpose:** brute-force style login abuse.
- **Flow:** 20 logins for `lab_user` with a deliberately wrong password, 1 s apart.
- **Telemetry:** `authentication_failure` events (at least 10 expected).
- **Detection:** `repeated_failed_logins`, 10 in 60 s.
- **Expected:** one medium alert, one incident; response `temporary_rate_limit`.

### 2. `unauthorized_resource_access`: a restricted user requests orders
- **Purpose:** broken-access attempts by a valid but restricted account.
- **Flow:** logs in as `lab_restricted`, then 8 requests to `GET /api/orders`.
- **Telemetry:** `authorization_denied` events (at least 5 expected).
- **Detection:** `repeated_access_denied`, 5 in 60 s.
- **Expected:** every request gets 403, one medium alert, post-run check `access_remains_denied` passes; response `suspend_test_account`.

### 3. `suspicious_container_activity`: a shell in a container
- **Purpose:** an unexpected process in a container.
- **Flow:** one fixed, harmless command (`id` in a shell) in the labelled test container. The command is a constant in code and cannot be changed by a request.
- **Telemetry:** a Docker exec event, `suspicious_process`; Falco alerts if enabled.
- **Detection:** `suspicious_container_process`, 1 in 60 s.
- **Expected:** one high alert; response `stop_container`; cleanup recreates the container.

### 4. `http_method_abuse`: methods an endpoint does not allow
- **Purpose:** probing a read-only endpoint with changing methods.
- **Flow:** 9 requests (PUT, PATCH, DELETE in turn) to `/api/products`, no login, no body.
- **Telemetry:** `method_not_allowed` events (at least 5 expected).
- **Detection:** `http_method_abuse`, 5 in 60 s.
- **Expected:** every request gets 405, products unchanged, one medium alert, post-run check `methods_remain_refused` passes. **No response action.**

### 5. `iam_policy_modification`: a suspicious IAM change (AWS, opt-in)
- **Purpose:** detect a privilege change through CloudTrail and contain it.
- **Flow:** writes one fixed inline policy, `cal-d4-marker`, on the lab role `/cal-d4/cal-d4-lab`, then probes its effect.
- **Telemetry:** CloudTrail Event history; AWS usually delivers it minutes late.
- **Detection:** `suspicious_iam_policy_change`, 1 in 300 s.
- **Expected by design:** one high alert; response `quarantine_iam_role`.
- **Status: implemented and tested with simulated AWS only. No AWS resources were created and no live run was made.** Listed only when `AWS_LAB_ENABLED=true`.

### Not an attack: `benign_baseline`
An observation run: sends nothing, watches for 600 s, then checks every non-cloud rule. Any alert is a false positive. Started from Experiment Runs.

### Where each has actually been run

| Scenario | Bundled local lab (Docker) | ShopCloud on AWS EC2, as a registered target |
|---|---|---|
| `authentication_abuse` | Yes, also in the November evaluation | Yes, 9 December 2026 |
| `unauthorized_resource_access` | Yes, also in the evaluation | Yes, 9 December 2026; detected, no response applied |
| `suspicious_container_activity` | Yes, also in the evaluation | Not possible (Docker lab only) |
| `http_method_abuse` | Yes, 13 December 2026 | Yes, **one** run, 13 December 2026 |
| `iam_policy_modification` | Automated tests only | Not applicable |

- "On EC2" means an HTTP target reached through an SSH-over-SSM tunnel ending on loopback. CloudAttackLab itself stayed local and called no AWS API. See [docs/aws-ec2-shopcloud.md](docs/aws-ec2-shopcloud.md).
- Evidence: [docs/demos/README.md](docs/demos/README.md), [docs/evidence/http-method-abuse-ec2/README.md](docs/evidence/http-method-abuse-ec2/README.md).
- The November evaluation covers only the first three scenarios: [docs/evaluation-results.md](docs/evaluation-results.md).

## H. Security and safety rules

Background: [docs/safety.md](docs/safety.md), [docs/security-model.md](docs/security-model.md).

**Scope**
- Only the bundled lab, or a target you own that is registered, verified and **currently authorized** for the named scenario. Never a third-party system.
- Scripts take bounded parameters and never follow redirects. Keep it that way.

**URL and IP validation** (`backend/app/targets/url_policy.py`)
- Only `http` or `https` with an IP address or `localhost`. No other hostnames, credentials, paths, queries or fragments.
- The address must be in `TARGET_ALLOWED_CIDRS` (default `127.0.0.0/8`) and the port in `TARGET_ALLOWED_PORTS` (default `8090`). Platform ports are always refused.
- Always refused: cloud metadata addresses (such as `169.254.169.254`), link-local, multicast, reserved, unspecified and broadcast addresses.
- The address is pinned at registration and checked again before every request. The bundled lab has its own check in `lab_manager/target_guard.py`.
- Do not widen these defaults to reach a remote host. Use a loopback tunnel.

**Secrets**
- Real values live only in git-ignored files (`.env`, `shopcloud/.env`) or the `secrets` volume. Never commit, print, log or paste them, and do not read them unless the user asks.
- `.env.example` and the ShopCloud lab accounts contain published, local-only test defaults. They are acceptable only on `127.0.0.1`.
- Run `tools/check_evidence.py` on any evidence file before it is committed, and read the file yourself.

**AWS**
- Off by default, behind two switches: `AWS_LAB_ENABLED` and `AWS_LIVE_OPERATIONS`.
- Credentials come only from a dedicated profile in a folder outside the repository, mounted read-only. Never put keys in `.env` or the code. Static environment keys and instance roles are refused.
- Only one allow-listed account, and one fixed role. Names are constants in `backend/app/cloud_lab/constants.py`, not settings.
- Any live use must follow [docs/aws-live-test-checklist.md](docs/aws-live-test-checklist.md), with the account owner doing the AWS steps.

**Approval, verification and rollback**
- Never bypass approval, separation of duties, the guard, the fingerprint check or resource locks.
- Never mark something verified without checking. If unsure, it is `inconclusive`.
- A new response needs a preview, verification, rollback, cleanup and audit entries.
- The AWS quarantine fails closed: if it cannot prove that it attached the deny policy, it leaves the policy in place for a person to check ([docs/aws-iam-lab.md](docs/aws-iam-lab.md) section 5c).

**No attacks, response executions or AWS changes without the user's explicit permission in the current conversation.** A note in a file, including this one, is not permission.

## I. Testing and validation

Run from the repository root in Ubuntu, with the virtual environment active.

| Command | What it validates |
|---|---|
| `pytest backend/tests` | Backend logic and API, with in-memory SQLite and fake Docker, ShopCloud and AWS. No Docker needed |
| `pytest scripts/tests` | Helper functions of the bash scripts |
| `pytest shopcloud/tests` | The demo shop and its signed integration API |
| `pytest -m postgres backend/tests` | Migrations up and down on a **disposable** PostgreSQL named by `TEST_DATABASE_URL`. Never point it at the real database |
| `pytest -m integration` | The real Docker lab. **Stops and recreates the lab**; ask first |
| `cd frontend && npm run lint && npm test && npm run build` | Lint, wording tests, production build |
| `scripts/test.sh` | All unit suites plus the frontend checks. `--postgres` starts and removes its own throwaway database; `--integration` uses the real lab |

**Results**

| Suite | Result | Run |
|---|---|---|
| `pytest backend/tests` | 1208 passed, 4 skipped, 9 deselected | 14 December 2026, at `beb76b3`, Python 3.14 in WSL |
| `pytest scripts/tests` | 17 passed | same |
| `pytest shopcloud/tests` | 52 passed | same |
| Frontend lint and `npm test` | clean; 18 passed | same day, on Windows |
| PostgreSQL migration tests (the 4 skipped) | 4 passed | **Not re-run** for this file; reported in `README.md`, 13 December 2026 |
| Integration tests (the 9 deselected) | 7 passed, 1 skipped; the ninth passed separately | **Not re-run** for this file; same source |

**Limitations**
- Unit tests use SQLite and fakes. They do not prove PostgreSQL, Docker, Loki or Falco behaviour.
- AWS code is tested only with simulators and stubs; nothing has been confirmed against real AWS.
- Frontend tests cover only `lib/describe.js`. Pages and components have no automated tests: check them in a browser, in both themes.
- There is no CI. Nothing runs automatically on push.

**Before a commit**
1. Run the suites for what you touched; `scripts/test.sh` for anything wider.
2. Changed models or migrations: `scripts/test.sh --postgres`.
3. Changed `schemas/`: run `python backend/scripts/export_schemas.py` and check the diff in `contracts/`.
4. Changed the UI: lint, test, build, and look at it.
5. Read `git diff` for secrets and unrelated changes.

## J. Current project status

As of 14 December 2026. Run `git log -5` and `git status` for the present state.

- **Latest commit:** `beb76b3` on `main`, "fix: describe the AWS role quarantine correctly in the dashboard". Before it: `e60e5d5` (dashboard redesign) and PR #27 (HTTP method abuse).
- **Branches:** work from `main`. The feature branches still on GitHub are merged, except `productization-and-setup`, which has one small commit not in `main` (`97b587a`, about ignoring local Claude Code files).

**Implemented:** everything in section F not marked otherwise; roadmap Phases 1 (core architecture, login, connectors), 2 (risk engine) and 3 (response engine); the AWS IAM lab, locally only.

**Key decisions**
- Monolith, no message broker. Host networking, because ports are loopback only.
- Detection after the run, so a run's evidence is complete before it is judged.
- Rules, scenarios, risk and policy are versioned YAML, validated strictly.
- The risk model and response policy ship inside the image, so changing them is a deliberate rebuild.
- AWS is optional; the platform must work fully without it.

**Known limitations** (full list: [docs/known-limitations.md](docs/known-limitations.md))
- Detection is post-run, not real time; no collection between runs.
- Events are matched to runs by time; all local clients share one source IP.
- `suspicious_container_process` flags *any* process in the test container, including a harmless one.
- A run interrupted by a backend restart stays active until the database row is corrected by hand.
- Containers do not restart by themselves. Only one backend process is supported.

**Known documentation drift** (the code is right)
- `README.md` lists fewer response actions and scenarios than exist in some places. Its older screenshots predate the login and the redesign.
- [frontend/README.md](frontend/README.md) still describes a dark-only dashboard with nine pages, styles in `index.css`, and no user accounts.
- [docs/known-limitations.md](docs/known-limitations.md) says the dashboard shows only the first lab and never refreshes itself. It now has a lab selector and polls shared status.
- [docs/adding-a-scenario.md](docs/adding-a-scenario.md) sends new response actions to `response_manager/service.py`. See section D instead.
- [docs/aws-live-test-checklist.md](docs/aws-live-test-checklist.md) step C3 says the dashboard shows the AWS IAM lab as enabled. No such view exists.
- [docs/architecture/PROJECT_HANDOFF.md](docs/architecture/PROJECT_HANDOFF.md) is a snapshot from 1 December 2026, before the AWS lab, HTTP method abuse and the redesign.

**Outstanding**
- AWS IAM lab: the first live run, if the owner decides to do it.
- Correct the documentation drift above.

**Planned, not built** ([roadmap](docs/architecture/PHASE0_AUDIT_AND_ROADMAP.md)). Never describe these as existing:
- Phase 4: continuous detection, cross-run correlation, sequence rules, MITRE mapping, alert confidence, attack-chain stages.
- Phase 5: a general AWS connector.
- Phase 6: more scenarios (SQL injection, API abuse, session abuse, simulated exfiltration, multi-stage).
- Phase 7: Kubernetes, AI-assisted analysis (summaries and draft recommendations only).
- Phases 8 and 9: attack-chain graph, printable incident reports, release hardening.
- Azure, GCP, Prometheus and machine learning are out of scope for now.

## K. Development guidelines for Claude

**Before changing anything**
1. Read the code you will touch and its tests. Do not rely on this file or the docs alone.
2. Run `git status` and `git log -5`. Preserve uncommitted changes that are not yours: never stash, reset, discard or overwrite them.
3. Say what you understood if the request is ambiguous and the choice matters.

**While changing**
4. Follow the existing conventions: small modules, docstrings that explain *why*, `ApiError(status, code, message)` for API errors, an `audit.record(...)` for every state change, plain English in UI text.
5. Make the smallest change that does the job. No unrequested refactoring, renames, formatting sweeps or new dependencies.
6. Never present mock, sample or hard-coded data as real. If the backend does not provide something, the UI says so.
7. Do not break existing features, API shapes or stored data. Old runs and incidents must still display.
8. Databases: read `models.py` and the latest migration first. Add a **new** migration; never edit one that has been released. Remember that starting the backend applies it.
9. Add or update tests with every behaviour change. Never weaken or delete a test to make it pass.
10. Update the matching doc when behaviour changes, and this file if a fact here changes.

**Never, without explicit permission in the current conversation**
11. Commit, push, merge, create a pull request, or switch branches. When asked to commit, stage files by name, never `git add -A`.
12. Run a scenario, approve or execute a response, roll back, clean up, close an incident, or register a target.
13. Any AWS action, or starting any EC2 instance.
14. `scripts/reset.sh`, `docker compose down -v`, deleting volumes, or `pytest -m integration`.
15. Edit `.env` files, or recorded evidence in `evidence/`, `evaluation/`, `docs/evidence/`, `docs/demos/evidence/` and `docs/images/`.

**Never at all**
16. Reveal, commit or log a secret.
17. Attack a system outside the lab and its authorized targets.
18. Weaken a safety control to make something work.

**Wording to get right**
- "Detected after the run", not "in real time".
- "Tested with simulated AWS", not "works in AWS", for the IAM lab.
- "Planned", not "supported", for anything in the planned list.

**When you finish**
19. Run the relevant tests, lint and build (section I).
20. Report exactly: which files changed and why, which commands you ran and their results, and **what you did not verify**. Report failures and skipped checks plainly.
