# Phase 3: Response Engine — audit and design

Status: **implemented** (1 December 2026) on branch `phase-3-response-engine`; section 2 describes the code before Phase 3. How it was built, and where it differs from this design, is in the roadmap's [Phase 3 status](PHASE0_AUDIT_AND_ROADMAP.md#phase-3-status); the user-facing description is [response engine](../response-engine.md). It continues the roadmap in [PHASE0_AUDIT_AND_ROADMAP.md](PHASE0_AUDIT_AND_ROADMAP.md) (section 11.5 and the Phase 3 row of section 12) and refines it against the code as it is today.

## 1. Repository state this design is based on

Checked on 30 November 2026, before writing:

| Item | State |
|---|---|
| Branch | `main`, clean working tree, equal to `origin/main` |
| Commit | `dff2a19` (merge of PR #22, Phase 2), on top of `de3dc69` (merge of PR #21, Phase 1) |
| Database (development environment) | Alembic `0005`, head |
| Backend version | 0.5.0 |
| Response rows in the development database | 44: 42 `reverted` (21 `temporary_rate_limit`, 21 `stop_container`), 1 `verified`, 1 `rejected` |

All file references below are to that commit.

## 2. Audit of the existing response engine

### 2.1 Lifecycle today

Code: `backend/app/response_manager/` (`service.py` 410 lines, `verification.py`, `revert.py`, `router.py`).

```
POST /incidents/{id}/responses (operator)          POST /responses/{id}/approve (approver)
          │                                                   │  one HTTP request does all of this:
          ▼                                                   ▼
   pending_approval ──reject (approver)──► rejected     approved ──execute──► executed ──verify──► verified
                                                          │                    │                    │
                                                          └──── error ────► failed ◄── check fails ─┘
                                                                                                    │
                        cleanup step or lab reset (marks status only) ──────────────────────► reverted
```

- **One action per incident**, fixed by the scenario's `response` section (`_planned_action`, `service.py:306`). The request has no body; nothing from the caller chooses the action, its parameters or its target. Only one *open* response per incident (`OPEN`, `service.py:44`; `response_already_open`).
- **Approve does everything synchronously** inside the HTTP request, under a process-wide `threading.Lock` (`_decision_lock`, `service.py:53`): approve → execute → verify → risk refresh, each stage committed with its audit row (`service.py:129-197`).
- **Re-check at approval**: the scenario's response is read again and must equal the stored row (`response_out_of_date`, `service.py:137`). The lab must be running.
- **Failure handling is honest**: any exception during execute or verify ends in `failed` with the stage and error (`_fail`, `service.py:395`); a response is never left `approved`.
- Two actions are implemented: `temporary_rate_limit` (ShopCloud `POST /lab/rate-limit`) and `stop_container` (`docker stop` of the lab's test container). `isolate_container` is accepted by the schema (`schemas/scenario.py:58`) but refused with `action_not_supported`.
- Scenario coverage: `authentication_abuse` → `temporary_rate_limit`; `suspicious_container_activity` → `stop_container`; **`unauthorized_resource_access` defines no response** (requests give `no_response_defined`); `benign_baseline` has none by design.

### 2.2 Approval and RBAC

- Roles (`models.py:61`): `viewer` < `operator` < `approver` < `admin`, cumulative. `require_operator` guards request, `require_approver` guards approve and reject (`router.py:46-58`). The decision is recorded as `decided_by` (the session user).
- `requires_approval: false` is refused when a scenario is loaded (`schemas/scenario.py:114`), so approval cannot be turned off.
- **Missing**: who *requested* a response is not a column (only in the `response.requested` audit row); there is no separation of duties (an approver may approve their own request; an `admin` is also an approver); a rejection has no reason; an approval never expires; there is no notion of an approval policy beyond "approver role".

### 2.3 Target checks before acting

- **Bundled lab** (`_target_for`, `service.py:338`): the scenario target must be the lab's configured target and the lab must be `running`; the client is the configured `TargetClient`, never an address from a request.
- **Registered target** (`_external_target`, `service.py:352`): URL policy re-checked, an active authorization naming the scenario (`authorization_for`, `targets/resolve.py:123`; it does not spend a run), lab verified, and the `response:<action>` capability `supported` (`connectors/capabilities.py:97`).
- **`stop_container`**: the container comes from the incident's own evidence (`_incident_container`, `service.py:251`; exactly one container or `no_container` / `several_containers`), must carry the test-target label and belong to the lab project — checked at request (`_check_stoppable`) and again by the adapter right before `docker stop`.
- Connector side: `TargetConnector.response_actions` maps an action to the target feature it needs (`connectors/base.py:90`); ShopCloud declares `temporary_rate_limit → rate_limit_control` (`connectors/shopcloud.py:44`); the HTTP connector declares none, so every `response:` capability is `unsupported` with a reason.

### 2.4 Verification

`verification.py`: `login_returns_429` sends `max_attempts + 2` deliberately wrong logins and requires the ones beyond the limit to be `429`; `container_not_running` inspects the container. Results (what was sent, what came back, `passed`) are stored in `verification_result`.

- Good: an HTTP 200 from the rate-limit endpoint is **not** treated as success; the outcome comes from observed behaviour.
- Missing: only pass/fail (an exception becomes `failed`, so "could not tell" and "did not work" look the same); no timeout policy, no repeat, no later re-verification; the verification traffic itself (wrong logins) is a side effect that is not previewed.

### 2.5 Revert and cleanup (the closest thing to rollback)

- `mark_reverted` (`revert.py:24`) sets applied responses of a lab to `reverted` with one audit row each. It is called by run cleanup (`scenario_engine/service.py:675-683`, when `disable_rate_limit`, `reset_target_state` or `recreate_test_container` succeeded) and by lab reset (`lab_manager/service.py:272`).
- **Not verified**: a response becomes `reverted` because the cleanup *request* succeeded, not because the limit was observed to be off or the container observed running.
- **Lab-wide, not per action**: the rate limit is one setting per ShopCloud, so turning it off reverts every response that turned it on. There is no explicit rollback endpoint and no captured pre-execution state, although ShopCloud already exposes `GET /lab/rate-limit` (`shopcloud/shop/main.py:233`) and Docker exposes the container state (`LabAdapter.inspect`).
- Rolling back `stop_container` today means recreating the test container (`recreate_service`), not starting the stopped one.

### 2.6 Risk Engine integration (Phase 2)

- A verified response lowers the score through the `verified_response` factor (−20 in model 2.0) while its status is `verified`; a `reverted` one shows 0 points with the reason (`risk/service.py:87`). `failed` never lowers risk.
- Triggers already exist: `response_verified` (approver as actor) and `response_reverted` (cleanup/reset actor), both in `incident_risk_assessments`.
- Missing: recommendations do not read the risk level; nothing distinguishes an *inconclusive* outcome (there is none); only one response can be counted.

### 2.7 Audit

Every stage writes an `audit_log` row (`response.requested`, `.approved`, `.rejected`, `.executed` with what was sent, `.verified`, `.failed`, `.reverted` with the trigger). Actors are the session user. Gaps: no reason on rejection, no record of the state *before* execution, no structured "attempt" history (a second attempt would overwrite `verification_result`).

### 2.8 Data model and API

- `response_actions` (`models.py:262`): `id, incident_id, action, parameters, status, requested_at, decided_at, decided_by, executed_at, verified_at, verification_result`. No plan, no order, no adapter, no target reference, no requester, no preview, no pre-state, no idempotency key. Status is a free `String(20)` checked only in code.
- Endpoints: `POST /incidents/{id}/responses`, `POST /responses/{id}/approve|reject`, `GET /responses/{id}`, `GET /audit`. **No list endpoint**: the dashboard loads every incident's details to build the Response Center (`frontend/src/lib/data.js:83`), one request per incident.

### 2.9 Frontend

- `ResponsePanel.jsx` (incident page and Response Center drawer) shows only the **latest** response of an incident (`ResponsePanel.jsx:32`) with its audit trail; Request / Approve / Reject are role-gated; approval asks for confirmation and then waits for execution and verification.
- `ResponseCenterPage.jsx` groups responses by status, with the risk breakdown of the incident.

### 2.10 Tests

`test_responses_api.py` (21 tests: request from scenario only, one open response, no execution without approval, reject changes nothing, approve → verify, no double approval, lab stopped, verification failure, execution failure, cleanup and reset revert, audit), `test_incident_lifecycle.py` (5, risk and revert explanations), `test_external_runs.py` (9, authorization and capability for registered targets), `test_container_scenario.py`, and the Docker integration tests `test_response_integration.py`, `test_container_falco_integration.py`, `test_incident_report_integration.py`. These are the regression baseline: **all must keep passing unchanged** (section 10).

### 2.11 Verdict per area

| Area | Verdict | Notes |
|---|---|---|
| Action and parameters from the scenario, never the request | **Keep** | Becomes "from the action catalog and policy", still never from the request body |
| Evidence-bound container selection and label checks | **Keep** | Moves into the Docker adapter's `validate` |
| Authorization, URL policy and `response:` capability for registered targets | **Keep, centralise** | One guard used for every adapter (section 5.5) |
| Mandatory approval, role checks, `decided_by` | **Keep, extend** | Add policies, separation of duties, expiry, reasons |
| Never leaving a response `approved`; `failed` with stage and error | **Keep** | Same rule for every action in a plan |
| Behavioural verification (`login_returns_429`, `container_not_running`) | **Keep, extend** | Add `inconclusive`, timeouts, repeat |
| Risk refresh on verified / reverted | **Keep** | Add rollback and inconclusive handling |
| Audit rows per stage | **Keep, extend** | Add reasons, pre/post state, attempts |
| Hard-coded `if action == "stop_container"` branches in `ResponseManager` | **Refactor** | Into adapters behind one interface |
| Synchronous approve-execute-verify in one request; process lock | **Refactor** | Durable jobs, compare-and-set transitions |
| Cleanup/reset marking `reverted` without verification | **Refactor** | Keep behaviour, add verification and an explicit rollback |
| One action per incident, no plan | **Missing** | Plans with ordered actions |
| Recommendations, impact preview, approval policies, rollback endpoint, list endpoint | **Missing** | Sections 5.1–5.7 |
| Response for `unauthorized_resource_access` | **Missing** | Needs a new ShopCloud action (section 6.3) |

## 3. Principles and non-goals

1. **Nothing executes without a person's approval**, unless a policy explicitly marks an action as safe to auto-run *and* the roadmap decision for auto-execution is taken (it is **off** in Phase 3; section 12).
2. **The core engine contains no provider logic.** ShopCloud, Docker and (later) AWS live in adapters.
3. **What is executed is exactly what was previewed and approved.** Approval binds to a preview fingerprint; drift requires a new approval.
4. **An outcome is never claimed without evidence.** Execute ≠ mitigated; rollback ≠ restored, until verified.
5. **Additive, reversible migration; existing endpoints and tests keep working.**
6. Non-goals for Phase 3: AWS actions (Phase 5), new detection (Phase 4), AI recommendations (Phase 7), a separate worker process or message broker (stays one FastAPI process, roadmap section 11).

## 4. Architecture overview

```
                        ┌──────────────────────── app/response/ (new, provider-neutral) ────────────────────────┐
 incident + risk ──►    │ RecommendationEngine ──► ResponsePlan (draft) ──► Preview ──► ApprovalPolicy ──► Jobs │
 (Phase 2), evidence,   │   rules: response_policies.yaml      actions[]    adapter.preview  approvals[]    worker │
 target capabilities    │                                                                           │          │
                        │   ExecutionGuard (authorization, capability, lab state, limits, locks) ◄──┘          │
                        │          │ execute / verify / rollback                                               │
                        └──────────┼───────────────────────────────────────────────────────────────────────────┘
                                   ▼
            ResponseAdapter interface ── LocalShopCloudAdapter (bundled lab, TargetClient)
                                      ── RegisteredShopCloudAdapter (connector client, authorization)
                                      ── DockerTestContainerAdapter (LabAdapter)
                                      ── (Phase 5) AwsAdapter  ── (none) HttpConnector: no adapter
```

The current `app/response_manager/` becomes a thin compatibility layer over `app/response/` (section 10).

## 5. Component design

### 5.1 Action catalog and the adapter interface

The **action catalog** is code (reviewed like code), one entry per action:

| Field | Meaning |
|---|---|
| `action` | e.g. `temporary_rate_limit` |
| `adapter_kinds` | which adapters can carry it out |
| `capability` | the `response:<action>` capability a registered target must have |
| `parameters_schema` | Pydantic model with bounds (today's `_planned_action` checks move here) |
| `disruptive` | blocks legitimate users or stops a workload (`stop_container`: yes; `temporary_rate_limit`: yes, it can block a real login) |
| `reversible` | `true` only if the adapter implements rollback with verification |
| `resource_key` | the shared thing it changes, e.g. `shopcloud:<lab_id>:rate_limit`, `docker:<container>` (section 5.5) |
| `verification` | check name, attempts, interval, timeout |
| `side_effects` | text shown in the preview (e.g. "verification sends 7 failed logins for lab_user") |

```python
class ResponseAdapter(Protocol):
    kind: str                                              # "local_shopcloud", "registered_shopcloud", "docker_test_container"
    def supported_actions(self) -> set[str]: ...
    def health(self, target: TargetRef) -> AdapterHealth: ...
    def validate(self, action: PlannedAction, ctx: ActionContext) -> None: ...          # raises with a reason; no side effects
    def capture_state(self, action: PlannedAction, ctx: ActionContext) -> dict: ...     # read-only; stored before execution
    def preview(self, action: PlannedAction, ctx: ActionContext) -> ImpactPreview: ...  # read-only; dry run
    def execute(self, action: PlannedAction, ctx: ActionContext) -> ExecutionResult: ...# idempotent for one idempotency key
    def verify(self, action: PlannedAction, ctx: ActionContext) -> VerificationResult: ...
    def rollback(self, action: PlannedAction, pre_state: dict, ctx: ActionContext) -> ExecutionResult: ...
    def verify_rollback(self, action: PlannedAction, pre_state: dict, ctx: ActionContext) -> VerificationResult: ...
```

`ActionContext` carries the resolved target (never a raw address), the incident's evidence, the actor and a deadline. Adapters never write to the database; the engine records everything.

### 5.2 Recommendation engine (A)

- **Input snapshot**: incident severity (highest alert), risk score and level (latest `incident_risk_assessments` row), alerts and their evidence (source IPs, users, containers), scenario id and its declared response, target kind, criticality and verified capabilities, whether the incident is ongoing (the Phase 2 `ongoing_activity` factor), and every previous response on the incident with its outcome.
- **Rules** in `backend/app/response/response_policies.yaml` (versioned like the risk model, validated strictly, read at start-up). A rule matches on rule id / scenario / severity / risk level / target kind / capability and proposes candidate actions with a priority and a reason template. Example:
  ```yaml
  version: "1.0"
  recommendations:
    - id: brute_force_rate_limit
      when: {rule_id: repeated_failed_logins, risk_level_at_least: medium}
      propose: {action: temporary_rate_limit, parameters: {max_attempts: 5, window_seconds: 60}, priority: 10}
      reason: "repeated failed logins from one source; a login rate limit slows guessing"
  ```
  The scenario's own `response` section becomes one implicit rule with the highest priority, so today's behaviour is reproduced exactly.
- **Output**: `response_recommendations` rows, each with: action, parameters, priority, **why** (matched rule and inputs), **evidence** (alert and event ids), **expected benefit**, **side effects**, `requires_approval` (always true in Phase 3, from the policy), `reversible`, and `blocked_reason` when it cannot run (e.g. "capability response:temporary_rate_limit unsupported: the target does not offer rate_limit_control"). Recommendations already in effect or previously failed are shown with that history, not silently re-proposed.
- **Never executes.** Generating recommendations only writes recommendation rows; the actor is `system` with the policy version.
- **Confidence**: alerts have no confidence until Phase 4; the field exists and shows "not available".

### 5.3 Response plans and multiple actions (B)

- **`response_plans`**: one per incident at a time (`draft`, `pending_approval`, `approved`, `running`, `completed`, `partially_completed`, `failed`, `cancelled`, `expired`), `created_by`, `policy_version`, `risk_level_at_creation`.
- **Actions in a plan** are `response_actions` rows (the existing table, extended): `plan_id`, `sequence`, `depends_on` (ids), `stop_on_failure` (default true), `adapter`, `target_ref`, `idempotency_key`, `requested_by`, `impact` (preview JSON + fingerprint), `pre_state`.
- **Action states** (enforced by a transition table in code and a `CHECK` constraint on PostgreSQL):
  `proposed → pending_approval → approved → executing → executed → verifying → verified | verification_failed | inconclusive`, plus `failed` (execution error), `rejected`, `cancelled`, `expired`, `skipped` (dependency not met), and for rollback `rollback_pending_approval → rolling_back → rolled_back | rollback_failed | rollback_inconclusive`. The existing `reverted` stays as "undone by cleanup or reset" (section 5.8).
- **Plan status is derived, never set by hand**: `completed` only if every non-skipped action is `verified`; any `failed` / `verification_failed` / `inconclusive` makes it `partially_completed` or `failed`. One failure can never mark a plan successful.
- **Ordering**: actions run in `sequence`; an action whose `depends_on` is not `verified` becomes `skipped` with the reason. Independent actions still run one at a time in Phase 3 (simpler and safer; parallelism is not needed for lab actions).
- **Retry safety**: each execution attempt carries the action's `idempotency_key`; adapters must make a repeat a no-op (rate limit: same values → same state; stop: already stopped → success with "already stopped"). Automatic retry only for *transient* errors raised **before** the adapter reports a change (connection refused, timeout before send); anything after → `inconclusive`, verified before any retry.
- **Cancellation**: a plan can be cancelled (operator who created it, or approver) while actions are `proposed`, `pending_approval` or `approved`; a running action finishes its current attempt; nothing already executed is undone by cancelling (that is rollback).

### 5.4 Impact preview (C)

Generated by `adapter.preview` **when the plan is submitted for approval** and stored on the action with a fingerprint (hash of action, parameters, target ref, pre-state summary):

| Field | Example (`temporary_rate_limit`, bundled lab) |
|---|---|
| Resource affected | ShopCloud of lab `evaluation`, `http://127.0.0.1:8081`, setting `login rate limit` |
| Exact change | `enabled: false → true, max_attempts: — → 5, window_seconds: — → 60` (from `GET /lab/rate-limit`) |
| Security benefit | Logins beyond 5 per 60 s from any client get 429 |
| Operational impact | Every client of this ShopCloud is limited, including legitimate users (all traffic has the Docker gateway as source IP) |
| Side effects of verification | 7 failed logins for `lab_user` |
| Reversible | Yes: restore the captured setting, verified by `GET /lab/rate-limit` and a login probe |
| Required permission | Lab control token (bundled) / control token + active authorization + `response:temporary_rate_limit` (registered) |
| Prerequisites | Lab running; no other plan holding `shopcloud:<lab>:rate_limit` |

At execution the engine re-runs `validate` and recomputes the fingerprint; a mismatch (state changed, target changed, capability lost) stops the action with `preview_out_of_date` and requires re-approval — the generalisation of today's `response_out_of_date`.

### 5.5 Approval policies (D) and the execution guard

- **Policy** (same `response_policies.yaml`, section `approval`): rules on `disruptive`, `reversible`, risk level, target criticality and `is_lab` produce `{required_role, approvals_required, separation_of_duties, expires_after_minutes}`. Default for Phase 3, matching today: every action needs one `approver`; **separation of duties on** for disruptive actions (the requester cannot approve); approval expires after 30 minutes if not executed.
- **`response_approvals`** table: one row per decision (`approved` / `rejected` / `overridden`), `decided_by`, role at the time, `reason` (required for rejection and override), `preview_fingerprint`, `decided_at`. A two-approval policy simply needs two rows from different users.
- **Administrator override**: an `admin` may approve where separation of duties would block (single-person lab), only with a reason, recorded as `overridden` and audited as `response.approval_overridden`. Override **never** bypasses the execution guard below.
- **Self-approval**: refused with `separation_of_duties` when the policy requires it; the check uses `requested_by` (new column) and the plan's creator.
- **Execution guard** (one function, used by every adapter, before every attempt): target authorization (registered targets: an active authorization naming the scenario — unchanged rule, still no run spent), `response:` capability `supported`, URL policy, lab `running`, resource lock free, approval valid and unexpired, preview fingerprint unchanged, per-incident and per-target limits (e.g. at most 5 executed actions per incident per hour, configurable), and `is_lab` true. Each refusal has a stable error code and an audit row.

### 5.6 Execution engine (E)

- **Durable jobs**: approving queues a `response_jobs` row (`execute`, `verify`, `rollback`, `verify_rollback`) instead of doing the work inside the HTTP request. An in-process worker thread (same process, like today's run threads) claims jobs with a compare-and-set update (`UPDATE … SET status='running' WHERE id=… AND status='queued'`), which replaces the process-wide lock for correctness and also holds with PostgreSQL row locks.
- **Resource locks**: a `response_resource_locks` row per `resource_key` while an action holds it. A second action on the same key is refused at preview time with "already in effect by action X" — this resolves today's ambiguity that one rate limit belongs to several responses.
- **Every attempt** is a `response_attempts` row: kind, started/finished, request summary (what was sent, never secrets), result, error, adapter version.
- **Recovery sweep at start-up**: a job left `running` by a crash becomes `inconclusive` and gets a `verify` job; never "assumed done".
- **Compatibility**: `POST /responses/{id}/approve` keeps its synchronous contract for single-action plans in Phase 3 by waiting for the job (bounded by the current timeouts), so existing clients, scripts and tests see the same final status. A `?wait=false` variant returns immediately for the new UI.

### 5.7 Verification engine (F)

- Outcomes: `passed`, `failed`, `inconclusive` (the check could not observe — target down, partial answers, timeout), `timed_out`.
- Per-action policy: attempts, interval, overall timeout. Example: `login_returns_429` once; `container_not_running` up to 3 times 2 s apart (stopping takes time).
- **Re-verify** endpoint (operator) for `inconclusive` / `verified` actions; each run is an attempt row; the action status follows the latest conclusive result.
- An HTTP success from the adapter's execute is recorded as `executed` only; `verified` needs `passed`.

### 5.8 Rollback engine (G)

- Declared per action (`reversible`). Phase 3: `temporary_rate_limit` (restore captured `GET /lab/rate-limit` state; verify the setting and, if the captured state was "off", that a login is not 429), `stop_container` (start the **same** container with `docker start`, verify running and healthy; if the container no longer exists, rollback is `rollback_failed` with "use lab reset"). `isolate_container` stays unimplemented.
- `pre_state` is captured by `adapter.capture_state` immediately before execution and stored on the action (no secrets).
- Rollback is an explicit, approved operation (`POST /responses/{id}/rollback`, approver; policy may require a reason), executed and verified like an action. `rolled_back` only after `verify_rollback` passes; otherwise `rollback_failed` / `rollback_inconclusive` and the action stays counted as applied for risk.
- **Cleanup and lab reset keep their behaviour** (they must still work when the platform restarts and a lab is reset): they keep marking applied actions `reverted` with the trigger, and in addition queue a `verify_rollback` job where the adapter can check (rate limit off; container recreated) and record the result. The status name stays `reverted` so the existing tests and the risk explanation ("reverted by lab.reset") are unchanged.

### 5.9 Risk Engine integration (H)

- Recommendations read the latest risk level and score (policy conditions such as `risk_level_at_least`).
- The `verified_response` factor keeps its meaning: an action counts while it is `verified` and not rolled back or reverted. `inconclusive`, `verification_failed`, `failed`, `rolled_back` never lower risk.
- New risk triggers: `response_rolled_back` and `plan_completed` (the existing `response_verified` and `response_reverted` stay). History in `incident_risk_assessments` is preserved; nothing is rewritten.
- Several verified mitigations: model 2.0 counts one (−20). Counting more is a **risk model change** (new version, e.g. 2.1 with "−20 per verified mitigation, at most −30"), decided separately and reassessed explicitly — not slipped in with Phase 3.

### 5.10 Audit and reporting (I)

New audit actions (all with actor = session user or `system`, object = plan or action): `response.recommended`, `response.plan_created`, `.plan_submitted`, `.previewed`, `.approved`, `.rejected` (with reason), `.approval_overridden` (with reason), `.approval_expired`, `.execution_started`, `.executed` (what was sent, pre-state summary), `.verified` / `.verification_failed` / `.verification_inconclusive`, `.rollback_requested`, `.rolled_back` / `.rollback_failed`, `.cancelled`, `.skipped`, `.refused` (guard error code). The run report and incident timeline gain the plan, each action and its attempts. A per-incident "response history" export (JSON) comes with the report.

## 6. Adapters

### 6.1 Local ShopCloud (bundled lab)

`temporary_rate_limit` via the configured `TargetClient` (`lab_manager/target.py`), state from `GET /lab/rate-limit`, verification `login_returns_429`, rollback to captured state. Same token handling as today (`X-Lab-Token` from `.env`, never logged).

### 6.2 Registered ShopCloud

Same actions through the connector's guarded client (`targets/resolve.py`), plus the authorization and capability guard. Known limitation kept from Phase 0: the control token is a bearer secret, not HMAC-signed like the integration API. Signing `/lab/*` is a ShopCloud change, proposed for Phase 3.4 (optional, section 9).

### 6.3 New ShopCloud actions (need ShopCloud changes, optional)

To give `unauthorized_resource_access` a real response: `disable_test_account` (a lab-only endpoint that disables one of the two synthetic accounts; reversible) and `revoke_sessions` (invalidate the account's tokens; not reversible). Both need a new feature flag in the handshake (e.g. `account_control`) so the capability model can gate them. Listed separately because it changes ShopCloud's interface (`docs/shopcloud-interface.md`).

### 6.4 Docker test container

`stop_container` (existing checks moved into `validate`), rollback with `docker start` (new `LabAdapter.start_test_container`, same label checks), `isolate_container` remains not implemented.

### 6.5 HTTP connector

No adapter. Every `response:` capability stays `unsupported` with the reason; recommendations show it as blocked, never hidden.

### 6.6 AWS (Phase 5, interface only)

The adapter contract above is what an `AwsAdapter` implements (attach deny policy, deactivate access key, block public S3 access, isolate instance via security group), with `capture_state` = current policy/key/ACL, preview = the exact policy document, and the scope guard (account, region, `cloudattacklab:lab=true` tag) inside `validate`. Nothing AWS-specific enters `app/response/`.

## 7. Data model (migration 0006, additive)

| Table / column | Purpose |
|---|---|
| `response_plans` | `id, incident_id, status, created_by, created_at, policy_version, risk_score_at_creation, risk_level_at_creation, cancelled_by, cancel_reason` |
| `response_recommendations` | `id, incident_id, action, parameters, priority, reason, evidence (JSON ids), benefit, side_effects, reversible, blocked_reason, policy_version, created_at, plan_id (nullable)` |
| `response_actions` + columns | `plan_id, sequence, depends_on (JSON), stop_on_failure, adapter, target_ref (JSON), requested_by, idempotency_key, impact (JSON), impact_fingerprint, pre_state (JSON), expires_at, rollback_of (nullable FK)` |
| `response_approvals` | `id, action_id, decision, decided_by, role, reason, preview_fingerprint, decided_at` |
| `response_attempts` | `id, action_id, kind (execute/verify/rollback/verify_rollback), started_at, finished_at, outcome, request (JSON, no secrets), result (JSON), error` |
| `response_jobs` | `id, action_id, kind, status, attempts, not_before, claimed_at, finished_at` |
| `response_resource_locks` | `resource_key (PK), action_id, acquired_at` |

**Backfill**: each existing `response_actions` row gets a one-action plan (`status` derived), `requested_by` from its `response.requested` audit row (`anonymous` before Phase 1), and its existing `decided_by` becomes one `response_approvals` row; `verification_result` becomes one `verify` attempt. Status values are unchanged (`verified`, `failed`, `reverted`, …), so the risk engine and the 44 existing rows read exactly as before. Downgrade drops the new tables and columns. Tested on PostgreSQL like 0004 and 0005.

## 8. API (new endpoints; all existing ones keep working)

| Method and path | Role | Purpose |
|---|---|---|
| `GET /responses` | viewer | List actions with filters (status, incident, plan), fixing the dashboard's per-incident loading |
| `GET /incidents/{id}/recommendations` | viewer | Current recommendations (generated on demand, stored) |
| `POST /incidents/{id}/plans` | operator | Create a draft plan from recommendation ids (body: ids and order only, never actions or parameters) |
| `GET /plans/{id}` | viewer | Plan, actions, previews, approvals, attempts |
| `POST /plans/{id}/submit` | operator | Generate previews; plan becomes `pending_approval` |
| `POST /responses/{id}/approve` | approver | Existing endpoint; body optional `{reason}`; policy and separation of duties apply |
| `POST /responses/{id}/reject` | approver | Existing endpoint; body `{reason}` (required for new plans; optional for legacy single responses) |
| `POST /responses/{id}/override` | admin | Approve despite separation of duties, reason required |
| `POST /responses/{id}/verify` | operator | Re-run verification |
| `POST /responses/{id}/rollback` | approver | Request an explicit rollback (then approved/executed per policy) |
| `POST /plans/{id}/cancel` | operator (creator) or approver | Cancel what has not run |
| `GET /response/policies` | viewer | Active policy file: version, recommendation rules, approval rules |

`POST /incidents/{id}/responses` stays: it creates a one-action plan from the scenario's response and submits it, so the existing flow and tests are unchanged.

## 9. Frontend

- **Incident page**: Response section becomes a plan view — recommendations (with why, evidence, benefit, side effects, blocked reasons), "Create plan" from selected recommendations, each action with its preview, approvals, attempts, verification and rollback; all actions are listed, not only the latest.
- **Approval dialog**: shows the full preview and requires a reason for rejection and override; buttons disabled with the reason when separation of duties applies.
- **Response Center**: uses `GET /responses`; groups by the new statuses (including `inconclusive`, `rollback_failed`); a "Needs attention" view (expired approvals, inconclusive, rollback failed).
- **Settings**: read-only Response policy panel (like the Risk model panel).

## 10. Backward compatibility

- `app/response_manager/service.py` keeps its public methods (`request`, `approve`, `reject`, `get`) as wrappers over the new engine; `revert.mark_reverted` keeps its signature.
- The 21 tests in `test_responses_api.py`, the incident lifecycle, external-run, container-scenario and Docker integration tests run **unchanged** as the regression gate, as in Phases 1 and 2.
- The `responses` relationship, `ResponseOut` fields and statuses stay; new fields are additive.

## 11. Safety and security requirements

1. No action without a valid approval bound to the current preview; no approval reuse across previews.
2. Every attempt passes the execution guard (authorization, capability, URL policy, lab state, `is_lab`, limits, locks).
3. Least privilege: adapters receive only the resolved client they need; the core never sees tokens; the registered-target control token stays separate from the integration key (as today); AWS will use a separate response role (Phase 5).
4. Parameters only from the action catalog / policy with bounds; the request body never supplies an action, a parameter or a target.
5. Evidence-bound targets (containers from the incident's events), label and project checks immediately before acting.
6. Separation of duties for disruptive actions; admin override only with a reason, always audited.
7. No secrets in audit rows, attempts, previews or logs (existing rule; tests extend to the new tables).
8. Honest outcomes: `inconclusive` instead of guessing; `rolled_back` only after verification.
9. Execution limits per incident and per target; resource locks prevent two actions fighting over one setting.
10. Policy and catalog files are validated at start-up; an invalid file stops the backend with the reason (same pattern as the risk model).

## 12. Decisions (approved 30 November 2026, as recommended)

1. **Separation of duties is on by default for disruptive actions.** An approver cannot approve their own request. An admin may, as an audited override (decision `overridden`, audit `response.approval_overridden`), which covers a single-person lab.
2. **`approve` stays synchronous** for compatibility; `?wait=false` returns at once for the new UI.
3. **ShopCloud changes are deferred** (`disable_test_account`, `revoke_sessions`, signed `/lab/*`) to the scenario-library phase. `unauthorized_resource_access` therefore still has no response in Phase 3.
4. **No auto-execution** in Phase 3.
5. **Risk model 2.1** (counting several verified mitigations) is decided separately, after Phase 3.

## 13. Implementation plan (each step tested, documented and committed separately)

| Step | Scope | Estimate |
|---|---|---|
| 3.1 | Migration 0006 with backfill and PostgreSQL test; models; `GET /responses`; dashboard switches to it | 1 day |
| 3.2 | `app/response/`: action catalog, adapter interface, adapters for the two existing actions; `ResponseManager` delegates; all existing tests unchanged | 1.5 days |
| 3.3 | Execution guard, previews with fingerprints, approvals table, policies file, separation of duties, override, expiry, rejection reasons | 1.5 days |
| 3.4 | Plans with ordering, dependencies, derived status, cancellation; jobs, attempts, resource locks, recovery sweep | 1.5 days |
| 3.5 | Verification outcomes and re-verify; explicit rollback with captured state and verification; cleanup/reset verification | 1 day |
| 3.6 | Recommendation engine and policy rules; risk integration (triggers, levels in rules) | 1 day |
| 3.7 | Frontend: plan view, preview/approval dialogs, Response Center rework, policy panel | 1.5 days |
| 3.8 | Docs (API contract, safety, architecture, user guide), Docker integration run in an isolated copy, upgrade of the development environment with a verified backup | 1 day |
| (opt.) | ShopCloud account-control actions and signed `/lab/*` (decision 3) | 1–2 days |

About 10 days, consistent with the roadmap's 5–7 days plus the items this audit added (plans, resource locks, rollback verification, compatibility layer).

## 14. Testing strategy

- Unit: catalog validation, policy file validation, each adapter against fakes (validate, capture, preview, execute idempotency, verify outcomes including inconclusive, rollback and its verification), state-transition table (every illegal transition refused), derived plan status, separation of duties and override, expiry, guard refusals with codes.
- API: every endpoint's role, CSRF covered by the existing global test, no body field can select an action or target, legacy endpoints unchanged.
- Concurrency: two approvals of the same action, two plans on one resource key, crash during execution (recovery sweep).
- Migration 0006 on PostgreSQL: backfill of all existing statuses, parity with models, downgrade, upgrade again.
- Integration (opt-in, isolated Compose projects as in Phases 1–2): a two-action plan on the bundled lab, a rollback with verification, a registered ShopCloud with authorization.
- Regression: the full existing suite unchanged.

## 15. Out of scope for Phase 3

AWS adapters and actions (Phase 5), Kubernetes, AI-generated recommendations (Phase 7, recommendations only), auto-execution, continuous detection and alert confidence (Phase 4), per-client response (needs distinct source IPs, Phase 4 attacker container), dashboard-wide reporting (Phase 8).
