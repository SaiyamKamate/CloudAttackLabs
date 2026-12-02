# Response engine

How CloudAttackLab recommends, approves, executes, verifies and rolls back response actions. This page covers backend version 0.6 (Phase 3 of the [roadmap](architecture/PHASE0_AUDIT_AND_ROADMAP.md); design and audit in [PHASE3_RESPONSE_ENGINE_DESIGN.md](architecture/PHASE3_RESPONSE_ENGINE_DESIGN.md)). Code: `backend/app/response/`.

## The rules that never change

- **Nothing changes a target until a person approves.** Approval cannot be switched off by a scenario or the policy file. Phase 3 has no automatic execution.
- **No request body chooses an action, a parameter or a target.**
  - Actions come from the scenario's `response` section or the policy's recommendation rules.
  - Parameters are bounded by the action catalog.
  - The target comes from the incident (its lab, or the container named in its evidence).
- **What runs is what was previewed.** Each action's preview is bound to a fingerprint: the action, its parameters and exactly what it acts on. If any of that changed, approval is refused with `response_out_of_date`, and the response must be requested again.
- **An outcome is never assumed.**
  - `executed` is not `verified`.
  - A check that cannot tell is `inconclusive`.
  - A rollback is `rolled_back` only after the restored state was verified.
- **Every step is audited**, and every attempt is recorded with what was sent and what came back. Secrets are never recorded.

## The pieces

| Piece | File | What it does |
|---|---|---|
| Action catalog | `catalog.py` | Every action, in code: its adapter, the capability it needs, whether it is disruptive and reversible, its parameter bounds, its verification check, and what to tell a person before they approve |
| Policy | `response_policies.yaml`, `policy.py` | Approval rules, execution limits and recommendation rules. A versioned file, validated strictly at start-up |
| Adapters | `adapters.py` | The only code that changes a target. One interface: `validate`, `capture_state`, `preview`, `execute`, `verify`, `rollback`, `verify_rollback` |
| Engine | `engine.py` | Plans, previews, approvals, the guard, execution, verification, rollback, recovery at start-up |
| Plans | `plans.py` | A plan's status, always derived from its actions |
| Recommendations | `recommend.py` | Which actions fit an incident, and why. Never executes |

Actions:

| Action | Adapter | Disruptive | Reversible | Verification | Rollback |
|---|---|---|---|---|---|
| `temporary_rate_limit` | `shopcloud_rate_limit` (bundled lab or registered ShopCloud) | yes | yes | `login_returns_429`: `max_attempts + 2` wrong logins; those over the limit must get 429 | Restore the setting captured with `GET /lab/rate-limit`; check the setting, and that one wrong login is not refused with 429 |
| `suspend_test_account` | `shopcloud_account` (bundled lab or registered ShopCloud with `account_control`) | yes | yes | `login_refused_account_disabled`: ShopCloud reports the account suspended with no sessions, and one deliberately wrong login gets 403 `account_disabled` (never a real password) | Restore the state captured with `GET /lab/accounts/<name>` (enable it); check the state, and that one wrong login gets 401 again |
| `stop_container` | `docker_test_container` | yes | yes | `container_not_running` (up to 3 checks, 1 s apart) | `docker start` the same container (label checks again); check it is running |

`suspend_test_account` is the response of `unauthorized_resource_access` (added in the mini-project, M1). Like `stop_container`, it takes no parameters: the account is the **one lab test account** the incident's evidence shows being refused while logged in (`authorization_denied` events, which carry the token's user). A name typed into a failed login is never used. The request is refused with `no_account`, `several_accounts` or `not_a_test_account` otherwise, and ShopCloud itself only lets its seeded test accounts change. Cleanup's `reset_target_state` and a lab reset enable the account again and mark the response `reverted` with a baseline check.

`isolate_container` is still not implemented.

## Lifecycle

```
recommend ──► plan (draft, actions "proposed") ──submit──► preview + "pending_approval" (expires)
                                                                  │
                      reject (reason) ◄───────────────────────────┤
                                                                  ▼ approve (policy: roles, separation of duties)
                                       guard ──refused──► stays pending (error code)
                                         │
                                         ▼
                         capture state ─► execute ─► "executed" ─► verify ─► "verified" | "failed" | "inconclusive"
                                                                              │
                     rollback (approver, reason) ─► restore ─► verify ─► "rolled_back" | "rollback_failed"
                     cleanup / lab reset ─► "reverted" (+ baseline check recorded)
```

The original one-click path still works. `POST /incidents/{id}/responses` creates a one-action plan from the scenario's own response, previewed and pending approval, and `approve` / `reject` work as before.

### Statuses

| Action status | Meaning |
|---|---|
| `proposed` | In a draft plan; nothing previewed or decided |
| `pending_approval` | Previewed; waiting for approval until `expires_at` |
| `approved` / `executed` | Being executed / changed on the target, being verified |
| `verified` | Verification passed; the change is in effect |
| `failed` | Execution failed, or verification showed it did not work |
| `inconclusive` | Verification could not tell (no answer, timeout), or an attempt was interrupted by a restart. Verify it again |
| `rolled_back` | Undone by an explicit rollback, and the restored state was verified |
| `rollback_failed` | A rollback was attempted but the restored state was not confirmed; the change may still be in effect |
| `reverted` | Undone by cleanup or a lab reset |
| `rejected`, `cancelled`, `expired`, `skipped` | Never ran: rejected (with a reason), plan cancelled, not approved in time, or an earlier action of the plan did not succeed |

A **plan's status** is derived from its actions:
- `completed` only if every action succeeded (verified, and possibly undone later);
- `partially_completed` if some succeeded and others did not;
- `failed` if something ran and nothing succeeded;
- otherwise `draft`, `pending_approval`, `in_progress`, `rejected` or `cancelled`.

One failed action can never make a plan `completed`.

### Order and failures in a plan

- Actions run in their order. Each depends on the one before, and an approver approves them in order (`earlier_action_pending` otherwise), or all at once with **Approve all**.
- If an action fails or is inconclusive, the actions after it are `skipped`.
- Cancelling a plan cancels what has not run. Anything already executed stays; use rollback for that.

## Approval policy

From `response_policies.yaml` (version 1.0):

| Rule | Value |
|---|---|
| Approvals needed | 1 distinct approver (can be set to 2) |
| Separation of duties | **On for disruptive actions** (both current actions): the person who requested an action cannot approve it |
| Admin override | An `admin` may approve their own request. It is recorded as decision `overridden`, with the reason, in `response_approvals` and in the `response.approved` audit row. The override never bypasses the guard |
| Expiry | A request not approved within 30 minutes becomes `expired` |
| Rejection | Records the reason. A reason is required for an action of a multi-action plan, and for rejecting a whole plan |
| Execution limit | At most 5 executed actions per incident per hour (rollbacks not counted) |

Roles are unchanged:
- `operator`: request, recommend, create, submit and cancel own plans, re-verify;
- `approver`: approve, reject, roll back, cancel any plan;
- `admin`: everything, including the override.

## The guard

Before every execution, and again before a rollback or re-verification, the engine checks (with the error code if not):

1. the incident's lab exists (`no_lab`), its target is the configured one (`unknown_target`) and it is running (`lab_not_running`);
2. for a registered target:
   - the URL policy (`target_url_refused`);
   - an active authorization naming the scenario (`not_authorized`; it does not spend a run);
   - the lab flag (`not_a_lab`);
   - the `response:<action>` capability (`capability_missing`);
3. for `stop_container`: the container named in the evidence is the lab's labelled test container (`target_refused`, `container_not_found`, `container_not_running`);
4. the preview still matches (`response_out_of_date`) and approval has not expired (`approval_expired`);
5. the execution limit (`execution_limit`);
6. the **resource lock**: one change in effect per shared setting (for example one ShopCloud's rate limit). A second action on the same resource is refused with `resource_busy`, naming the action that holds it, until that one is rolled back, reverted or failed.

## Verification, rollback, cleanup

- A successful HTTP answer from the target is recorded as `executed` only. `verified` needs the check to pass.
- **Verify again** (`POST /responses/{id}/reverify`, operator) re-runs the check for an `inconclusive` or `verified` action.
- **Rollback** (`POST /responses/{id}/rollback`, approver, reason required) uses the state captured just before execution. If that state could not be captured, rollback is refused (`rollback_state_unknown`); use cleanup or a lab reset.
- **Cleanup and lab reset** keep their behaviour: they mark applied actions `reverted`. Since Phase 3 they also record a **baseline check** in `rollback_result` and as a `verify_rollback` attempt: the rate limit is off, the suspended test account is enabled again, or the recreated test container is running. The status stays `reverted` either way, and the check says honestly whether it could confirm.
- **Recovery at start-up:** an attempt left unfinished by a crash or restart is marked `interrupted`, and its action becomes `inconclusive` (to be verified again). An approved action that never started becomes `failed`.

## Risk Engine integration

- Recommendations read the incident's risk level; a policy rule can require a minimum (`min_risk_level`).
- Only a `verified` action lowers the risk score (the `verified_response` factor, −20 in risk model 2.0). `inconclusive`, `failed` and `rollback_failed` never lower it.
- Risk is reassessed on `response_verified`, `response_reverted` and the new `response_rolled_back` trigger. The explanation names what undid a response ("reverted by rollback by alice").
- Counting several verified mitigations would be a risk model change (2.1), decided separately.

## Recommendations

`POST /incidents/{id}/recommendations` (operator) works out the candidates; `GET` returns the latest set. They come from:
- the scenario's own response (priority 100);
- every policy rule whose detection rule ids and minimum risk level match.

The same action proposed twice is merged.

Each recommendation states:
- **why:** the rule, the scenario, the risk score and level, and whether the activity is ongoing;
- **evidence:** alert ids, rule ids, event count, source IPs, users and containers;
- **benefit and side effects**, and whether it is reversible;
- **approval:** always required;
- **when it cannot run, why** (guard result, already in effect, already requested).

Alert confidence shows as not available until Phase 4. A recommendation is a snapshot: creating a plan re-checks that its action is not already waiting or in effect (`already_in_effect`).

## API

| Method and path | Role | Purpose |
|---|---|---|
| `GET /responses` | viewer | List actions (filters: `status`, `incident_id`, `plan_id`, `limit`), newest first |
| `GET /responses/{id}` | viewer | One action, with `approvals` and `attempts` |
| `POST /incidents/{id}/responses` | operator | The scenario's response as a one-action plan (no body) |
| `POST /responses/{id}/approve` | approver | Body optional `{reason}`; `?wait=false` returns once approved |
| `POST /responses/{id}/reject` | approver | Body `{reason}` (optional for a single action) |
| `POST /responses/{id}/reverify` | operator | Verify again |
| `POST /responses/{id}/rollback` | approver | Body `{reason}` (required) |
| `GET`, `POST /incidents/{id}/recommendations` | viewer / operator | Latest recommendations / work them out now |
| `GET`, `POST /incidents/{id}/plans` | viewer / operator | List plans / create a draft from `{recommendation_ids}`. For an evidence-bound action (`stop_container`, `suspend_test_account`) the container or account is taken from the evidence again; `409 recommendation_out_of_date` if it no longer matches the recommendation |
| `GET /plans/{id}` | viewer | A plan with its actions |
| `POST /plans/{id}/submit` | operator | Preview every action; ask for approval |
| `POST /plans/{id}/approve` | approver | Approve and run every waiting action in order |
| `POST /plans/{id}/reject` | approver | Body `{reason}` (required) |
| `POST /plans/{id}/cancel` | operator (creator) or approver | Cancel what has not run |
| `GET /response/policy` | viewer | The active policy and each action's effective approval rule |

Any field in a request body other than `reason` (and `recommendation_ids` for a new plan) is ignored.

## Data (migration 0006)

- **New tables:**
  - `response_plans`, `response_recommendations`;
  - `response_approvals` (one row per decision);
  - `response_attempts` (execute, verify, rollback, verify_rollback);
  - `response_resource_locks`.
- **`response_actions` gains** plan, order, dependencies, adapter, target, resource key, requester, preview and fingerprint, captured state, expiry and rollback result.
- **Existing responses kept their status.** Each became a one-action plan, with:
  - its requester taken from the audit log;
  - its decision as an approval row (role `unknown`);
  - its verification result as an attempt;
  - a lock if it is still in effect.
- **The downgrade** drops the additions.

## Changing the policy

1. Edit `backend/app/response/response_policies.yaml` and raise `version`.
2. Rebuild and restart the backend: `docker compose up -d --build backend`. The file is part of the image and read at start-up; an invalid file stops the start with the reason.

**Settings → Response policy** shows the active version, the override rule, the limit, each action's effective approval rule and the recommendation rules.
