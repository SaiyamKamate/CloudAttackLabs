# Demonstration 2: unauthorized resource access on the local ShopCloud

Runbook for the mini-project's second demonstration, with the `suspend_test_account` response added in M1. Every command and result below was executed and observed on 2 December 2026 (branch `mini-project-m0-m1`). The evidence file is [`evidence/demo2-unauthorized-resource-access-20261202T163548Z.json`](evidence/demo2-unauthorized-resource-access-20261202T163548Z.json).

A first attempt the same day exposed a defect and was recorded separately: [`evidence/demo2-first-attempt-plan-defect-20261202.json`](evidence/demo2-first-attempt-plan-defect-20261202.json). See section 12.

## 1. Objective

Show the full loop on the bundled lab:
- a logged-in but restricted test account repeatedly asks for a resource it may not read; ShopCloud refuses it with real HTTP 403 `access_denied` records;
- CloudAttackLab detects it with `repeated_access_denied`, opens an incident and scores it with risk model 2.0;
- a person requests the recommended suspension of that account, and a different person approves it;
- the platform suspends the account and revokes its sessions, verifies it, rolls it back, verifies the rollback, and records the whole lifecycle in the audit log.

## 2. Architecture and prerequisites

```
demo-operator ─┐                         ┌─► ShopCloud (bundled lab, 127.0.0.1:8081)
demo-approver ─┼─► backend API :8000 ────┤      access_denied (403) JSON log lines
dashboard :5173┘   scenario engine       │      /lab/accounts/<name>[/disable|/enable] (lab token)
                   detection → incident → risk 2.0 → recommendation → plan → approval
                   → execute (suspend + revoke sessions) → verify (login_refused_account_disabled)
                   → rollback (enable) → verify rollback → audit
```

The prerequisites are the same as [demonstration 1](local-authentication-abuse.md#2-architecture-and-prerequisites):
- the platform rebuilt and started with `scripts/start.sh --build --lab`. The ShopCloud image must contain M1: `GET /lab/accounts/lab_user` without a token answers `403`, not `404`. That was checked before the run;
- the two local test users `demo-operator` (operator) and `demo-approver` (approver);
- the credentials file `~/cal-demo-credentials`.

Only the two **seeded, synthetic** ShopCloud test accounts (`lab_user`, `lab_restricted`; `docs/shopcloud-interface.md` section 2) can be suspended. No real account or real password is involved.

## 3. Target setup and authorization

- **Target:** the bundled lab `evaluation` (ShopCloud on 127.0.0.1:8081), as in demonstration 1. No target authorization is needed for the platform's own lab.
- A registered ShopCloud would need:
  - an active scenario authorization;
  - the `account_control` feature in its handshake. `shopcloud-demo` still lists the four older features until it is rebuilt and re-verified.
- **Check the lab:**
  ```bash
  ~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py lab
  ```

## 4. Execution steps

Scripted:
```bash
cd "/mnt/d/Projects/Cloud Labs Project/cloudattacklab-week1"
~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py d2
```

How this run was made:
- As in demonstration 1, the recorded run used a working copy of this script, committed afterwards as `tools/run_local_demo.py` with the same API calls.
- This is the **second** attempt of the day.
  - The first attempt, run `38d6ab66-bbd2-45cf-9c33-1ccf4bb8d7d4`, stopped at step 3: plan creation was refused with `409 invalid_response_parameters`. That was a defect, explained in section 12. Nothing was approved or executed.
  - Its incident (`2d61a35b-1e10-4eb6-b535-1e0e6f81c55a`) and recommendation were recorded in the first-attempt evidence file, and the run was cleaned up.
- The defect was then fixed, the backend rebuilt (`scripts/start.sh --build`; the lab kept running), and the run below made from the start.

| # | Step (required by the demonstration) | Call | As | Observed |
|---|---|---|---|---|
| 1 | Generate the scenario | `POST /labs/{lab}/runs {"scenario_id": "unauthorized_resource_access"}` | demo-operator | run `871c7833-467c-47db-b886-3ed125029421`, 16:35:48 → 16:35:55 UTC, `completed` |
| 2 | Inspect the evidence: one seeded test account | `GET /alerts/{id}`, `GET /events/{id}` | demo-operator | the only account in the evidence is `lab_restricted`, a seeded test account |
| 3 | Request through the approval workflow | `POST /incidents/{id}/recommendations`, `POST /incidents/{id}/plans`, `POST /plans/{id}/submit` | demo-operator | plan `4b2f3c59-6e76-4413-bd0b-bc0dff82acfc`, `pending_approval` |
| — | (separation of duties) | `POST /plans/{id}/approve` | demo-operator | refused: `403 forbidden`, "This needs the 'approver' role; you are 'operator'." |
| 4–5 | A different authorized user approves; it executes | `POST /plans/{id}/approve {"reason": …}` | demo-approver | plan `completed`, action `verified` |
| 6 | Account suspended, sessions revoked | execution result plus an independent check | — | `disabled: true`, `active_sessions: 0`, `sessions_revoked: 4`; a session opened before approval went from 403 to **401** on `GET /api/orders` |
| 7 | Wrong login gets 403 `account_disabled` | `POST :8081/api/login` (wrong password) | — | **403** `{"error": "account_disabled"}` |
| 8 | Roll back | `POST /responses/{id}/rollback {"reason": …}` | demo-approver | `rolled_back`, rollback verified |
| 9 | Enabled again; wrong login gets 401 | rollback check plus `POST :8081/api/login` (wrong password) | — | `disabled: false`; **401** `{"error": "invalid_credentials"}` |
| 10 | Audit trail of the lifecycle | `GET /audit?object_type=response_action&object_id=…` | demo-operator | section 10 |
| — | Cleanup | `POST /runs/{run}/cleanup` | demo-operator | run `cleaned_up` |

About the session check in step 6:
- Before approval, the tool logs in once as `lab_restricted` with its published synthetic seed password, to hold an open session.
- That session reads `GET /api/orders` → 403 (the role is restricted, but the session is valid).
- After the suspension, the same token gets 401: the session was revoked.
- `sessions_revoked: 4` is every open session the account had. The preview, taken before the tool logged in, showed 3 open sessions; the tool's login made a fourth. The first three are consistent with this run's own logins (pre-flight check, scenario script, post-run check). The first attempt's sessions had been cleared by its cleanup reset.

In the dashboard:
1. **Attack Scenarios → Unauthorized Resource Access → Run scenario.**
2. **Incidents →** the new incident: check the evidence on **Alerts**.
3. **Response:** generate recommendations, create and submit the plan.
4. As the approver: **Approve**.
5. Later, **Roll back** with a reason.

## 5. Expected telemetry (observed)

- The scenario logged in as `lab_restricted` and requested `GET /api/orders` 8 times: `denied_403: 8, granted_200: 0, errors: 0, access_control_failed: false`.
- The post-run check `access_remains_denied` passed (403).
- 9 events were stored for the run: 8 `authorization_denied` and the scenario's 1 `authentication_success`.
- Behind the alert, the original ShopCloud records are 8 × `access_denied`, all HTTP 403, for `lab_restricted`.
- One of them, as stored (`docker:shopcloud:bbfd72df-1831-4eb8-8505-dad4c29e941d`):
  ```json
  {"timestamp": "2026-12-02T16:35:48.615Z", "service": "shopcloud", "level": "warning", "event": "access_denied",
   "request_id": "bbfd72df-1831-4eb8-8505-dad4c29e941d", "source_ip": "172.22.0.1", "method": "GET",
   "path": "/api/orders", "status": 403, "username": "lab_restricted", "message": "Role is not allowed to read orders"}
  ```

## 6. Detection and incident workflow (observed)

- **Rule:** `repeated_access_denied`, threshold 5 in 60 s, grouped by user and path.
- **Alert** `363ccf73-4e53-428d-87cb-1541396c60bb`: "8 authorization_denied events from username=lab_restricted, raw.path=/api/orders within 7s (threshold 5 in 60s)."
- **Incident** `74c5a981-e859-48c8-8975-3ac00c168b5c`, opened 16:35:55 UTC.

## 7. Risk assessment (risk model 2.0, observed)

```
Risk score: 46 out of 100.   Level: medium.
+40: the highest alert severity is medium.
+6: 3 event(s) over the detection threshold of 5 (2 points each, at most 20).
+0: 0 additional correlated alert(s).
+0: the asset criticality of the bundled lab is medium.
+0: no event arrived after the incident was opened within the last 15 minutes.
```

- The history row has trigger `new_alert`, score 46, model 2.0.
- After the rollback the score is 46 again: a rolled-back response no longer lowers risk.

## 8. Response and approval workflow (observed)

- **Recommendation:** `suspend_test_account`, parameters `{"username": "lab_restricted"}`, from the scenario's response (priority 100), not blocked.
  - The account is **not** a parameter anyone types. It is the one lab test account that the incident's `authorization_denied` events name. ShopCloud records the token's user on a 403, so it is authenticated.
  - Policy 1.0 has no separate rule for this action; it was not changed.
- **Impact preview** shown before approval:
  - resource: "test account 'lab_restricted' on ShopCloud of lab 'shopcloud' (lab evaluation)";
  - current state: "enabled, 3 active session(s)";
  - change: "suspend 'lab_restricted': every login is refused and every session it holds is revoked".
- **Requester:** `demo-operator`. **Approver:** `demo-approver` (role approver), decision `approved`, with the approver's reason recorded. The operator's own attempt was refused. The plan recorded risk 46 (medium) at creation.
- **Response** `956d155b-c734-44b0-a001-7b459d9da559`: requested 16:35:56.840, approved 16:35:57.437, executed 16:35:57.497, verified 16:35:57.543.
  - Execution sent `POST /lab/accounts/lab_restricted/disable`.
  - ShopCloud answered `{"disabled": true, "active_sessions": 0, "sessions_revoked": 4}`.

## 9. Verification and rollback (observed)

- **Verification `login_refused_account_disabled`:** `passed: true`.
  - `GET /lab/accounts/lab_restricted` returned `disabled: true, active_sessions: 0`.
  - One deliberately wrong login was answered `403`, as expected.
  - No real password was sent.
- **Independent checks** (made by the tool directly against ShopCloud, outside the platform):

  | Check | Result |
  |---|---|
  | Open session, before the suspension: `GET /api/orders` | 403 (restricted role, session valid) |
  | The same session, after the suspension | **401** (session revoked) |
  | Wrong login while suspended | **403** `account_disabled` |
  | Wrong login after the rollback | **401** `invalid_credentials` |

- **Rollback**, as the approver with the reason "Demo 2: roll back the suspension":
  - it sent `POST /lab/accounts/lab_restricted/enable`; the status is now `rolled_back`;
  - the rollback check `account_restored` found `disabled: false`, and a wrong-login probe got `401`, so `verified: true`;
  - the attempts are `execute: succeeded`, `verify: passed`, `rollback: succeeded`, `verify_rollback: passed`.

## 10. Evidence to capture

The evidence file holds:
- the run with its summary and post-run check;
- the event counts and types, the raw ShopCloud event names and statuses, a sample record, and the accounts in the evidence;
- the alert, the incident, and the risk score, explanation and history;
- the recommendations, the submitted and approved plan, and the refused self-approval;
- the response with its preview, approvals, attempts and verification;
- the independent checks, the rollback with its verification, the risk after rollback, the cleanup, and the audit trail.

It contains no cookies, tokens or passwords.

The audit trail for the response, in order:

| Time (UTC) | Actor | Action |
|---|---|---|
| 16:35:56.841 | demo-operator | `response.requested` |
| 16:35:57.442 | demo-approver | `response.approved` |
| 16:35:57.498 | demo-approver | `response.executed` |
| 16:35:57.544 | demo-approver | `response.verified` |
| 16:35:57.615 | demo-approver | `response.rollback_requested` |
| 16:35:57.729 | demo-approver | `response.rolled_back` |

Screenshots: none were captured for this run. To add them, sign in to the dashboard and capture the alert's evidence, the incident's risk breakdown, and the Response panel (verified, then rolled back).

## 11. Cleanup

- The tool runs the scenario's cleanup (`reset_target_state`) at the end. Observed: run `cleaned_up`.
- The response stays `rolled_back`: it was already undone and verified.
- ShopCloud's reset also re-enables every account. Had the rollback been skipped, cleanup or a lab reset would have marked the response `reverted`, with a baseline check that the account is enabled.

## 12. Troubleshooting and notes from this run

| Symptom | Cause | What to do |
|---|---|---|
| `409 invalid_response_parameters` "suspend_test_account takes no parameters…" when creating the plan | **Defect found by this demonstration** (first attempt, run `38d6ab66-bbd2-45cf-9c33-1ccf4bb8d7d4`, incident `2d61a35b-1e10-4eb6-b535-1e0e6f81c55a`). Plan creation re-validated the account derived from the evidence as if it were a supplied parameter. The same applied to `stop_container`. Nothing was approved or executed; the run was cleaned up | Fixed in `backend/app/response/engine.py`: evidence-bound actions are derived from the evidence again, and the plan is refused with `recommendation_out_of_date` if that no longer matches. Rebuild the backend (`scripts/start.sh --build`) |
| `409 no_account`, `several_accounts`, `not_a_test_account` | The evidence does not name exactly one seeded test account | Expected safety refusals; nothing is changed |
| `409 recommendation_out_of_date` | The evidence changed after the recommendation | Generate recommendations again |
| Response `failed` at execution: `GET /lab/accounts/<name> returned HTTP 404` | The lab's ShopCloud image predates M1 | Start the lab through the Lab Manager (**Lab → Start**, or `tools/run_local_demo.py lab` when it is stopped), which runs `docker compose up --build`; check that `GET :8081/lab/accounts/lab_user` without a token answers 403 |
| `capability_missing` for a registered target | Its handshake lacks `account_control` | Rebuild that ShopCloud, then **Verify connection** in Target Management (admin) |
| `403 separation_of_duties` | The approver also requested it | Use another approver |

Not covered by this run:
- the registered-target path;
- screenshots, as in demonstration 1.
