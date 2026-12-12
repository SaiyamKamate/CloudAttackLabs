# Demonstration 1: authentication abuse (brute-force login) on the local ShopCloud

Runbook for the mini-project's first demonstration. Every command and result below was executed and observed on 2 December 2026 (branch `mini-project-m0-m1`). The evidence file is [`evidence/demo1-authentication-abuse-20261202T163148Z.json`](evidence/demo1-authentication-abuse-20261202T163148Z.json).

## 1. Objective

Show the full loop on the bundled lab:
- a controlled password-guessing attack against ShopCloud produces real `login_failed` records;
- CloudAttackLab detects it with `repeated_failed_logins`, opens an incident and scores it with risk model 2.0;
- a person requests the recommended rate limit and a different person approves it;
- the platform executes it, verifies it with `login_returns_429`, and records every step in the audit log;
- cleanup turns the limit off again.

## 2. Architecture and prerequisites

```
demo-operator ─┐                         ┌─► ShopCloud (bundled lab, 127.0.0.1:8081)
demo-approver ─┼─► backend API :8000 ────┤      login_failed JSON log lines on stdout
dashboard :5173┘   scenario engine       └─◄ telemetry: docker logs (TELEMETRY_SOURCE=docker)
                   detection → incident → risk 2.0 → recommendation → plan → approval
                   → execute (POST /lab/rate-limit) → verify (login_returns_429) → audit
```

Needed:
- Docker inside WSL 2 Ubuntu (see `docs/install.md`), and `.env` from `scripts/setup.sh`. Nothing in `.env` is changed by this demonstration.
- The platform rebuilt and started. This also starts the bundled lab and rebuilds its ShopCloud image from the working tree:
  ```bash
  scripts/start.sh --build --lab
  ```
  Observed: backend and dashboard images built, `Backend and database answers at http://127.0.0.1:8000/api/v1/health`, `Dashboard answers at http://127.0.0.1:5173/`.
- Two local test users with different roles, so that separation of duties holds (the policy requires it for disruptive actions):

  | User | Role | Does |
  |---|---|---|
  | `demo-operator` | operator | runs the scenario, requests the response |
  | `demo-approver` | approver | approves it |

  Create them once with the platform's CLI. The password is prompted, not echoed:
  ```bash
  docker exec -it cloudattacklab-backend-1 python -m app.auth.cli create-user demo-operator --role operator
  docker exec -it cloudattacklab-backend-1 python -m app.auth.cli create-user demo-approver --role approver
  ```
  For the scripted run, keep both in a private file `~/cal-demo-credentials` (`chmod 600`), with the lines `DEMO_OPERATOR`, `DEMO_OPERATOR_PASSWORD`, `DEMO_APPROVER` and `DEMO_APPROVER_PASSWORD`. Never commit it. Deactivate the users afterwards on **Settings → Users** if you want.
- The project's Python environment in WSL (`~/.venvs/cloudattacklab`) for `tools/run_local_demo.py`.

## 3. Target setup and authorization

- **Target:** the bundled lab `evaluation`, whose ShopCloud is published on 127.0.0.1:8081 only. The bundled lab belongs to the platform, so no target authorization is needed: the Lab Manager and the target guard only allow the lab's own address.
- A registered target (`shopcloud-demo`, Target Management) would need an active, time-boxed scenario authorization from an admin. It was not used here (section 12).
- **Check and start the lab:**
  ```bash
  ~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py lab
  ```
  Observed on the first call, made with the working copy of the tool (section 4):
  - the lab had stopped (all three containers exited);
  - the tool started it through the Lab Manager (`POST /labs/{id}/start`, which runs `docker compose up --build` and rebuilt the lab's ShopCloud image), then reported `status=running … target_healthy=True`;
  - Falco is optional and stayed stopped (`FALCO_ENABLED` is off).

## 4. Execution steps

Scripted:
```bash
cd "/mnt/d/Projects/Cloud Labs Project/cloudattacklab-week1"
~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py d1
```

How this run was made:
- The recorded run used a working copy of this script, which was committed afterwards as `tools/run_local_demo.py` with the same API calls. The committed version differs only in three ways:
  - it names evidence files with a timestamp;
  - it treats Falco as optional when checking the lab. The working copy did not, so it re-issued one harmless `POST /labs/{id}/start` before the run (`docker compose up` with nothing to change);
  - it has none of the one-off steps below.
- The committed tool's `lab` step was then run against the same environment and reported the lab running and healthy.
- The raw ShopCloud records in section 5 (`alert_evidence_raw_event_names`, `…_http_statuses`, `…_sample`) were added to the evidence file after the run, by read-only `GET /events/{id}` calls. The first export had no raw records, because the alert's event list omits them.
- This run came before the plan-creation fix described in [demonstration 2](local-unauthorized-resource-access.md#12-troubleshooting-and-notes-from-this-run). It was not affected: `temporary_rate_limit` takes its parameters from the scenario, not from the evidence.

The tool goes through the same API the dashboard uses, as the two users:

| # | Call | As | Observed |
|---|---|---|---|
| 1 | `POST /labs/{lab}/runs {"scenario_id": "authentication_abuse"}`, then poll `GET /runs/{id}` | demo-operator | run `6052ae7f-0b57-4a9b-a251-9dd582545ce1`, 16:31:48 → 16:32:09 UTC, `completed` |
| 2 | `GET /events?run_id=…`, `GET /alerts?run_id=…`, `GET /events/{id}` | demo-operator | section 5 |
| 3 | `POST /incidents/{id}/recommendations` | demo-operator | one recommendation, `temporary_rate_limit` (section 8) |
| 4 | `POST /incidents/{id}/plans`, then `POST /plans/{id}/submit` | demo-operator | plan `1eb22936-e7b9-4784-8d18-7574ce453ec2`, `pending_approval` |
| 5 | `POST /plans/{id}/approve` | demo-operator | refused: `403 forbidden`, "This needs the 'approver' role; you are 'operator'." |
| 6 | `POST /plans/{id}/approve {"reason": …}` | demo-approver | plan `completed`, action `verified` |
| 7 | `POST /runs/{run}/cleanup` | demo-operator | run `cleaned_up`, response `reverted` |

In the dashboard, the same steps are:
1. **Attack Scenarios → Repeated Failed Login Attempts → Run scenario.**
2. **Incidents →** the new incident **→ Response**: generate recommendations, create and submit the plan.
3. As the approver: **Approve**.
4. **Runs → Cleanup.**

## 5. Expected telemetry (observed)

- The scenario script sent 20 logins for `lab_user` with a wrong password: `attempts_sent: 20, unauthorized_401: 20, rate_limited_429: 0, errors: 0`.
- 20 events were stored for the run, all `authentication_failure`.
- Behind the alert, the original ShopCloud records are 20 × `login_failed`, all HTTP 401, from `172.22.0.1` (the lab network's gateway; every bundled-lab client has this address).
- One of them, as stored (`raw_event_reference` `docker:shopcloud:e2622ed7-7198-469b-806d-933445398f44`):
  ```json
  {"timestamp": "2026-12-02T16:31:48.867Z", "service": "shopcloud", "level": "warning", "event": "login_failed",
   "request_id": "e2622ed7-7198-469b-806d-933445398f44", "source_ip": "172.22.0.1", "method": "POST",
   "path": "/api/login", "status": 401, "username": "lab_user", "message": "Invalid username or password"}
  ```

## 6. Detection and incident workflow (observed)

- **Rule:** `repeated_failed_logins`, threshold 10 in 60 s, from the scenario.
- **Alert** `3d3d9df4-c4df-4cab-be9d-fc2afdb9cf5a`: "20 authentication_failure events from source_ip=172.22.0.1 within 20s (threshold 10 in 60s)." 20 linked events, from 16:31:48.867 to 16:32:09.567.
- **Incident** `92e0a33c-b803-40a7-9d7e-4a061cb2b61d`, opened 16:32:09 UTC, with correlation key `run:6052ae7f…|resource:shopcloud|ip:172.22.0.1`.

## 7. Risk assessment (risk model 2.0, observed)

```
Risk score: 60 out of 100.   Level: high.
+40: the highest alert severity is medium.
+20: 10 event(s) over the detection threshold of 10 (2 points each, at most 20).
+0: 0 additional correlated alert(s).
+0: the asset criticality of the bundled lab is medium.
+0: no event arrived after the incident was opened within the last 15 minutes.
```

- The history row has trigger `new_alert`, score 60, model 2.0.
- After the verified response, the score is **40 (medium)**, with the extra line `-20: a response action (temporary_rate_limit) was verified as working.`

## 8. Response and approval workflow (observed)

- **Recommendation:** `temporary_rate_limit`, `{"max_attempts": 5, "window_seconds": 60}`, priority 100, not blocked. The scenario's own response and the policy rule `brute_force_rate_limit` both match this incident. The recommender merges them into one recommendation, which carries both reasons:

  > "The scenario 'authentication_abuse' defines this response. Repeated failed logins from one source: a login rate limit slows password guessing. Context: risk 60 (high), highest severity medium."

- **Impact preview** shown before approval:
  - resource: "ShopCloud of lab 'shopcloud' (lab evaluation): the login rate limit";
  - current state: `enabled: False, max_attempts: 5, window_seconds: 60`;
  - change: "enable the login rate limit: at most 5 login attempts per 60 seconds".
- **Policy:** version 1.0; the action is disruptive, so separation of duties applies. The plan recorded risk 60 (high) at creation.
- **Requester:** `demo-operator`. Their own approval attempt was refused (403, operator role).
- **Approver:** `demo-approver` (role approver). Decision `approved`.

## 9. Verification and rollback (observed)

- **Response** `c3f6068c-6bb8-4f1f-881b-3e7d7460e6a7`: requested 16:32:11.328, approved 16:32:11.427, executed 16:32:11.514, verified 16:32:11.989.
- **Verification `login_returns_429`:** 7 deliberately wrong logins for `lab_user` (`max_attempts + 2`) answered `[401, 401, 401, 401, 401, 429, 429]`. Both attempts beyond the limit were blocked, so `passed: true`. No real password was sent.
- **Rollback by cleanup:** the scenario's cleanup step `disable_rate_limit` turned the limit off, and the response became `reverted`. The baseline check found `{"enabled": false, …}`, with outcome `passed`.
- An explicit rollback (`POST /responses/{id}/rollback`, approver, reason required) is also available. Demonstration 2 shows it.

## 10. Evidence to capture

The evidence file holds all of the following, with no cookies, tokens or passwords:
- the run with its script summary;
- the event counts and types, the raw ShopCloud event names and statuses, and one sample record;
- the alert, the incident, and the risk score, explanation and history;
- the recommendations, the submitted and approved plan, and the refused self-approval;
- the response with its preview, approvals, attempts and verification result;
- the risk after the response, the cleanup result, and the audit trail.

The audit trail for the response, in order:

| Time (UTC) | Actor | Action |
|---|---|---|
| 16:32:11.328 | demo-operator | `response.requested` |
| 16:32:11.434 | demo-approver | `response.approved` |
| 16:32:11.515 | demo-approver | `response.executed` |
| 16:32:11.989 | demo-approver | `response.verified` |
| 16:32:12.221 | demo-operator | `response.reverted` (cleanup) |

Screenshots: none were captured for this run (section 12). To add them, sign in to the dashboard and capture the incident's risk breakdown and the Response panel with the verified action.

## 11. Cleanup

- The tool runs the scenario's cleanup at the end (`POST /runs/{id}/cleanup`), so the rate limit is off and the lab is at its baseline. Observed: run `cleaned_up`, response `reverted`, baseline check passed.
- Nothing else needs undoing. The lab stays running for the next demonstration.
- `scripts/stop.sh` stops the platform without deleting data.

## 12. Troubleshooting and notes from this run

| Symptom | Cause | What to do |
|---|---|---|
| The lab row says `running`, but the run fails pre-flight or ShopCloud is unreachable | WSL shut down, which stops every container; the database row is from before | `tools/run_local_demo.py lab` (or **Lab → Start**) starts it through the Lab Manager |
| `403 forbidden … needs the 'approver' role` | Approving as the operator | Approve as a different user with the approver role |
| `403 separation_of_duties` | The approver also requested the action | Use another approver (an admin may override with a reason; that is audited) |
| `409 resource_busy` | Another applied rate-limit response holds the lab's rate limit | Clean up that run, or reset the lab. In this environment the registered target `shopcloud-demo` has such a response from 20 November; the bundled lab `evaluation` does not |
| `409 run_in_progress` | Another run is active on the lab | Wait for it, or clean it up |

Not covered by this run:
- the registered target path (`shopcloud-demo`), which needs an admin to re-verify the target and grant a new authorization;
- screenshots, because the dashboard sign-in for the demo users was not available to the assistant that executed the run.
