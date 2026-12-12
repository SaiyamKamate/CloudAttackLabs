# AWS IAM lab (demonstration 4): design and IAM setup

**Status:** implemented locally (code, templates, simulator plan, opt-in Compose override and
readiness checks). Nothing has been created in AWS and no live AWS call has been made. The lab is
**off by default** and stays off until both switches below are set. Before any live use, follow
[the controlled live-test checklist](aws-live-test-checklist.md).

Demonstration 4 shows CloudAttackLab detecting a suspicious IAM policy change through
CloudTrail, raising an incident, and containing it with an approved, verified,
reversible quarantine, all against one purpose-built IAM role in a sandbox account.

## 1. Switches and allow-lists

| Setting | Default | Meaning |
|---|---|---|
| `AWS_LAB_ENABLED` | `false` | Shows the lab and lets an admin record experiment authorizations (database only). |
| `AWS_LIVE_OPERATIONS` | `false` | Without it, no AWS API is ever called. Needs `AWS_LAB_ENABLED=true`, exactly one account on `AWS_ALLOWED_ACCOUNTS`, a region, and all three role ARNs (the backend refuses to start otherwise). |
| `AWS_ALLOWED_ACCOUNTS` | empty | 12-digit account ids an authorization may name. Empty refuses every grant. |
| `AWS_ALLOWED_REGIONS` | empty | Lab regions an authorization may name, e.g. `us-east-1`. The AWS session's configured region must be one of them. |
| `AWS_LAB_PROFILE` | empty (`cal-d4` in `docker-compose.aws.yml`) | Named profile for the base session, read from the profile files only (section 7). Required for live operations (the default profile is never used). It must name a region, and neither it nor any `source_profile` it chains to may set `web_identity_token_file` or `credential_source`. |
| `AWS_LAB_MONITOR_ROLE_ARN`, `AWS_LAB_SCENARIO_ROLE_ARN`, `AWS_LAB_RESPONDER_ROLE_ARN` | empty | The three platform roles under `/cal-d4/`, in an allow-listed account. Never echoed. |
| `CLOUDTRAIL_SETTLE_INTERVAL_SECONDS` / `CLOUDTRAIL_SETTLE_TIMEOUT_SECONDS` | `30` / `900` | How often and how long a run waits for its CloudTrail events. |
| `AWS_OWNERSHIP_SETTLE_SECONDS` | `900` | How long after the platform's last AWSDenyAll write CloudTrail is given before ownership is decided (section 5c). 300 to 3600. |
| `AWS_LAB_CONFIG_DIR` | none | Compose only: the host folder holding the `cal-d4` profile, mounted read-only (section 7). |

**Two regions, never confused.** The *lab region* is the region an authorization names;
the platform's AWS session must be configured for it, and it is checked against the
authorization and the allow-list. The *CloudTrail lookup region* is always `us-east-1`:
IAM is a global service, so CloudTrail records IAM API calls in US East (N. Virginia)
(`awsRegion: "us-east-1"`) and keeps them in that region's Event history whatever the lab
region (commercial `aws` partition). `LookupEvents` is therefore always called in
`us-east-1`, and the CloudTrail source refuses a client for any other region before calling
it (a lab-region client would silently find nothing). Normalized events keep the event's own
`awsRegion`. IAM clients themselves use IAM's global endpoint. This follows AWS's
documentation for global service events; it has not been observed against a live account yet,
and the first live run should confirm `awsRegion` on the recorded `PutRolePolicy`.

No credential is ever stored by CloudAttackLab. AWS access comes only from a dedicated AWS
profile in a host folder mounted read-only into the backend by the opt-in
`docker-compose.aws.yml` (section 7); environment-variable keys, container and web-identity
credentials and EC2 instance roles are refused.

## 2. The lab role and its policies

Everything CloudAttackLab may touch is one IAM role, **`/cal-d4/cal-d4-lab`**, tagged
`cloudattacklab:lab=true`. Its name, path and policy names are fixed in code
(`backend/app/cloud_lab/constants.py`), not settings.

| Policy | Kind | Purpose |
|---|---|---|
| `cal-d4-lab-boundary` | customer-managed, **permissions boundary** | Caps the role at four read-only calls on itself (`iam:GetRole`, `ListRoleTags`, `ListRolePolicies`, `ListAttachedRolePolicies`). |
| `cal-d4-baseline` | customer-managed, **attached** | Normal permissions: `GetRole` and `ListRoleTags` on itself. |
| `cal-d4-marker` | **inline**, written by the scenario | Adds `ListRolePolicies`/`ListAttachedRolePolicies` on itself, and `s3:ListAllMyBuckets` (outside the boundary, so it never takes effect). |
| `AWSDenyAll` | AWS-managed, attached by the response | The quarantine. |

The baseline is a managed policy, not an inline one, on purpose: `iam:PutRolePolicy`
writes inline policies only, so the scenario can never overwrite or replace it.

Expected probe results, as the lab role (P1 `iam:GetRole` self, P2 `iam:ListRolePolicies`
self, P3 `s3:ListBuckets`):

| State | P1 | P2 | P3 |
|---|---|---|---|
| Baseline | allow | deny | deny |
| Marker written | allow | allow | deny |
| Quarantined | deny | deny | deny |
| After rollback | allow | deny | deny |
| After cleanup | allow | deny | deny |

A rollback never gives the marker's permission back: it removes `cal-d4-marker` first and ends at
the baseline (or, if AWSDenyAll stays because it was there before or is not established as the
platform's, with all three denied). See section 5c.

## 3. Platform roles

The operator's own principal (for example an IAM Identity Center role) may only assume
three roles, each with one job. Templates are in [`lab/aws-iam/`](../lab/aws-iam/).

| Role | Allowed | Explicitly denied |
|---|---|---|
| `cal-d4-monitor` | `cloudtrail:LookupEvents`; read the lab role and its two managed policies; assume the lab role (probe sessions only). | Every managed-policy change, boundary change, inline write or delete. |
| `cal-d4-scenario` | `iam:PutRolePolicy` on the lab role. | `PutRolePolicy` on any other resource; every managed-policy action (create, version, set default, delete, attach, detach); boundary and trust changes; `DeleteRolePolicy`; everything else (`NotAction` deny). |
| `cal-d4-responder` | Attach/detach on the lab role **only when** `iam:PolicyARN` is `AWSDenyAll`; `DeleteRolePolicy` on the lab role; the monitor's reads. | Attach/detach of any other policy; every other managed-policy action; `PutRolePolicy`; boundary and trust changes. |

`cloudtrail:LookupEvents` has no resource-level permission, so the monitor may call it only
with `aws:RequestedRegion` = `us-east-1`.

**Platform permissions boundary.** All three platform roles get the boundary
`cal-d4-platform-boundary` (`cal-d4-platform-boundary.json`): the union of what any of them may
do (the lookup in `us-east-1`, reads of the lab role and its two policies, assuming the lab role,
inline writes on the lab role, attach/detach of AWSDenyAll on the lab role). A policy attached to a
platform role by mistake, even `AdministratorAccess`, cannot reach anything else, and every
platform role is explicitly denied changing or removing a boundary or a managed policy.

**Trust.** The lab role trusts only `cal-d4-monitor`, and only with a session name matching
`cal-d4-probe-*`. The three platform roles trust only the operator's principal, and only with a
session name matching `cal-d4-*` (the platform names its sessions `cal-d4-<role>-<random>`). The
operator cannot assume the lab role directly.

### What AWS enforces, and what only the code enforces

| Safeguard | Enforced by |
|---|---|
| The lab role never exceeds four reads on itself, whatever policy is added | **AWS** (permissions boundary; no platform role may change it) |
| The baseline cannot be overwritten, versioned, detached or deleted by the platform | **AWS** (managed policy; explicit denies; responder's `iam:PolicyARN` condition) |
| Quarantine attaches and detaches only `AWSDenyAll` | **AWS** (condition) and code |
| The scenario writes only the inline policy named `cal-d4-marker` | **Code only.** IAM has no condition key for an inline policy's name. The code never takes a name or document from a request; pre-flight refuses a role with any inline policy; even a differently named policy stays inside the boundary. |
| Cleanup deletes only `cal-d4-marker` | **Code only** (same reason for `DeleteRolePolicy`). Since the baseline is managed, `DeleteRolePolicy` cannot remove it anyway. |
| A platform role cannot exceed the lab's actions, even if given more | **AWS** (`cal-d4-platform-boundary`; boundary changes denied) |
| CloudTrail is read only in `us-east-1` | **AWS** (`aws:RequestedRegion`) and code |
| Credentials only from the read-only profile; no environment keys or instance role | **Code** (`BotoAwsClients` refuses to start) and Compose (`AWS_EC2_METADATA_DISABLED`, read-only mount) |

The policy logic is checked by unit tests with a small evaluator
(`backend/tests/iam_eval.py`: boundary, explicit deny, `NotAction`/`NotResource`,
conditions). It does not model SCPs, resource or session policies; before the live
demonstration, confirm the templates in the account with the IAM policy simulator (section 8).
The expected decisions (61 cases) are one list, `backend/app/cloud_lab/simulation.py`, which the
tests evaluate against the templates and the simulator plan uses.

## 4. Pre-flight, response and cleanup

**Pre-flight** (before any run; as `cal-d4-monitor`) refuses the role unless:
- path `/cal-d4/` and the lab tag are present;
- the boundary is `cal-d4-lab-boundary` at the expected ARN, with the expected document (SHA-256 of the canonical JSON);
- `cal-d4-baseline` is attached at the expected ARN with the expected document, and it is the **only** attached policy;
- there is **no** inline policy at all;
- the probes show the baseline row (checked separately, as the lab role).

**Quarantine** (`quarantine_iam_role`, approved on its own, section 5c) captures the pre-state,
then attaches `AWSDenyAll`; it is refused if AWSDenyAll is already attached. **Rollback** (needs
an active authorization) is the cleanup below run from the response: marker first, then
AWSDenyAll only on established ownership (section 5c); it never restores the marker. Neither
touches the baseline.

**Cleanup** (`reset`; needs no authorization, so an expired one never blocks a return to
the baseline):
1. delete `cal-d4-marker` if present;
2. verify its exact absence with `ListRolePolicies` and `GetRolePolicy` (not with probes, which
   AWSDenyAll denies anyway); otherwise stop and **leave the quarantine in place** (section 5b);
3. detach `AWSDenyAll` only if it was not attached before the experiment;
4. verify the baseline: attached, expected document, nothing else attached, no inline policy.

Cleanup never attaches, detaches, rewrites or deletes the baseline. If the baseline is
wrong, cleanup fails and says so; the user repairs it.

## 5. Experiment authorization

An admin grants one authorization per lab at a time (`POST /api/v1/cloud-labs/{lab_id}/authorizations`):
one allow-listed account and region, the fixed role, named scenarios, at most 60 minutes,
at most 3 runs, 1 attempt by default (at most 3). Its scope fingerprint must be echoed back
by the operator who starts a run, who must not be the granting admin. At run start the
platform re-checks everything, including the account and region AWS reports, and at least
20 minutes left. Execute and rollback need an active authorization; cleanup does not.
**Rollback needs the authorization to be active when it runs**, and it can lift AWSDenyAll only
`AWS_OWNERSHIP_SETTLE_SECONDS` (15 minutes) after the attach: a run near the end of a 60-minute
authorization may leave no time for it. That is never a dead end: `POST /api/v1/runs/{id}/cleanup`
needs no authorization (an expired or revoked one never blocks a return to the baseline) and
lifts AWSDenyAll under the same ownership rules.
Account ids are shown masked (last four digits) everywhere except the authorization row.

## 5a. A run of `iam_policy_modification`

`POST /api/v1/labs/{lab_id}/runs` with `scenario_id`, `authorization_id` and
`confirm_scope_fingerprint` (the request cannot name a policy, document, role or parameter).
Everything below is refused, with nothing changed and no run spent, until step 6 passes.

1. Both switches on; the lab is `aws-iam-lab`; the scenario is a `cloud` scenario on `aws_iam`
   (the AWS lab runs nothing else, and no other lab runs it).
2. One run per lab at a time.
3. AWS access is built (the monitor, scenario and responder roles, assumed from the base session).
4. STS `GetCallerIdentity` as the monitor role gives the account (the caller must be
   `cal-d4-monitor`). STS does not return a region: the lab region is the session's
   configured region, which must be allow-listed (checked when the clients are built) and
   must be the region STS answered in.
5. The authorization is checked under a row lock: active, not expired, at least 20 minutes
   left, a run left, the exact fingerprint, an operator other than the granter, the scenario,
   the attempts, and the account and session region from step 4 equal to the authorization
   and the allow-lists.
6. Pre-flight (read-only, as the monitor role): the role's path, tag and boundary;
   `cal-d4-baseline` the only attached policy, with the expected ARN and document hash; no
   inline policy; then probes P1/P2/P3 at the baseline (allow/deny/deny). A failure is audited
   as `run.refused` and the authorization's run is not spent.
7. The run and the spent run are committed together; `run.start` records the masked account,
   region, fingerprint and pre-flight results.
8. In the background: the CloudTrail feed is built (not polled during the run); the script gets
   an `IamScenarioHandle` with only `probe()`, `write_marker()` and `wait_for_marker_effect()`.
   `write_marker()` re-checks that the authorization is neither revoked nor expired, then the
   baseline, then puts the fixed `cal-d4-marker` as the scenario role, at most `attempts` times.
9. The script has `timeout_seconds` (at most 180); then the handle is closed (every later call
   is refused) and the thread is given 45 s more. Every AWS call has 5 s connect / 10 s read timeouts.
10. CloudTrail is polled in `us-east-1` (see section 1) every `CLOUDTRAIL_SETTLE_INTERVAL_SECONDS` until the event count stops
    growing, at most `CLOUDTRAIL_SETTLE_TIMEOUT_SECONDS`. The collector is joined for that plus
    30 s, then cancelled (its wait is interruptible) and joined 60 s more: it never outlives the run.
11. Detection runs `suspicious_iam_policy_change` over the run's events.
12. On success the marker stays for the response (section 5c). On any failure or crash, the fixed
    cleanup `reset_iam_lab_role` runs automatically as the responder role.

**Cleanup** (`POST /api/v1/runs/{id}/cleanup`) needs live operations and the run's account from
STS, but no active authorization: an expired or revoked one never blocks a return to the
baseline. It is refused (`run_superseded`, nothing changed) for a run that a later run of the lab
has superseded: the role state then belongs to the later run (its marker, its quarantine and its
ownership ledger), so only that run's cleanup may act on it. See 5b.

## 5b. Cleanup: states, failure and manual recovery

`reset_iam_lab_role` runs as the responder role and is the only cleanup. It never detaches,
rewrites or deletes `cal-d4-baseline` and never detaches AWSDenyAll to make a run look
successful: AWSDenyAll is lifted only in step 4, after steps 2 and 3 pass. Whether it may be
lifted at all needs both the **captured pre-response state** (the run's pre-flight value, always
`false`, and the `pre_state` of every `quarantine_iam_role` response of the run that reached
execution: `true` anywhere means never detached; a missing value means never detached) **and
established ownership** (section 5c, *Ownership of AWSDenyAll*): an AWSDenyAll is detached only when
CloudTrail shows that every attach and detach of it on the lab role since the run's pre-flight was
made by the platform. With no platform write at all, an AWSDenyAll found is someone else's and is
left exactly as it is (`independent_quarantine`). The decision is in `summary.cleanup`
(`quarantine_preexisting`, `ownership`, `independent_quarantine`) and on the cleanup audit row.

| Step | Check | If it fails: stage | AWSDenyAll |
|---|---|---|---|
| 1 | Delete `cal-d4-marker` if `ListRolePolicies` lists it | `aws_error` | unchanged |
| 2 | **Exact marker absence**: `ListRolePolicies` does not list `cal-d4-marker` *and* `GetRolePolicy` for that name answers `NoSuchEntity`, on two consecutive reads, retried up to 10 times 3 s apart (IAM is eventually consistent) | `marker_not_removed` | **kept** |
| 3 | Rest of the role is the baseline: boundary and baseline documents as expected, nothing else attached or inline | `baseline_mismatch` | **kept** |
| 4a | Pre-response state not captured, or ownership not established, while AWSDenyAll is attached | `pre_state_unknown` (cause `ownership_pending` or `ownership_ambiguous` when that is why) | **kept** |
| 4 | Detach AWSDenyAll, only if the captured state says the experiment attached it. An error is treated as *outcome unknown* | `quarantine_detach_failed` → fail-closed | maybe lifted |
| 5 | Policies exactly as expected, on two consecutive reads (IAM may still list a policy just detached) | `verification_failed` → fail-closed if lifted | — |
| 6 | Probes at the baseline (P1 allow, P2 deny, P3 deny), or all deny if AWSDenyAll was pre-existing | `probes_mismatch` → fail-closed if lifted, else `uncertain` | — |
| – | All passed | `restored` | lifted (unless pre-existing) |

Probes are never proof that the marker is gone: while AWSDenyAll is attached they are all
denied anyway. Step 2 is the proof; probes only confirm the effective permissions afterwards.

**Fail-closed after a lift.** If step 4 detached AWSDenyAll (or may have) and anything after
it cannot be verified (a wrong or failed read, an AWS error, probes that disagree or cannot
run), cleanup puts back exactly what it removed and proves it independently:
1. the responder re-attaches AWSDenyAll: the only write, and never the baseline or any other
   policy (a policy someone else attached meanwhile is left for a person);
2. the **monitor** role, not the responder, must read AWSDenyAll as attached on two consecutive
   reads (retried for IAM propagation; an error on the re-attach is verified, not trusted);
3. the lab role's own probes must all be denied.

Both proven: `requarantined`, i.e. the role is contained, the run reports why (`cause`), and a person
investigates before the next cleanup (`requires_manual`), except when the only cause was a
detach error after the role had been verified clean, which a plain retry resolves. Otherwise:
**`uncertain`**: nothing more is tried, `quarantined` is reported only from a successful read,
and a person must intervene. Without a lift nothing is ever attached: a new quarantine is a
response, which needs a person, so a probe disagreement there is reported as `uncertain` too.
**Runs stay blocked until recovery is verified.** While any run of the lab has a cleanup with
`requires_manual` (`uncertain`, `requarantined` for a cause other than a detach error,
`baseline_mismatch`, `verification_failed`, `pre_state_unknown`, `role_missing`), a new run is
refused with 409 `recovery_required`, before AWS is called and before the authorization is used.
This holds even when pre-flight alone would now pass (for example, probes that look right again).
The only way to clear it is for an operator to run `POST /api/v1/runs/<id>/cleanup` on that run
and get `restored`, i.e. the platform re-verifies the marker's absence, the baseline, the policies
and the probes. The run's `summary.cleanup` then records `verified_by`. Pre-flight still checks
the role itself before every run.

For a `requires_manual` cleanup, `summary.cleanup` also keeps the probe results (`probes`,
`probe_tries`: allow, deny or an error code per probe) and stage-specific `recovery` steps.

**Where a failure shows.** A failed automatic cleanup leaves the run `failed` with an error
`… automatic cleanup failed: [UNCERTAIN STATE, manual intervention required: | role re-quarantined
…:] stopped at '<stage>': <why> (AWSDenyAll is still attached … | is not attached | unknown;
cal-d4-baseline is intact | is NOT as expected). Retry with POST … | Do not retry until a person
has checked the role …`. The run's `summary.cleanup` holds `outcome` (`partial`), `stage`,
`cause`, `requires_manual`, `quarantined`, `baseline_ok`, `error` and `at`; the `cleanup` audit
row holds the same plus the steps done and probe results. A failed manual cleanup answers 502
with the same text and leaves the run's status unchanged. A cloud run turns `failed` only after
its automatic cleanup is over, so a manual cleanup can never run at the same time.

**Manual recovery.**
1. Read the run's `summary.cleanup.stage`. Leave AWSDenyAll attached.
2. `marker_not_removed`, `quarantine_detach_failed`, `aws_error`: usually transient (IAM lag,
   throttling, an expired session). Retry `POST /api/v1/runs/<id>/cleanup`; it is idempotent.
3. `baseline_mismatch` or `verification_failed`: someone changed the role or a policy. Do not
   retry blindly. In the AWS console (or CLI) as an administrator, compare the role with
   `lab/aws-iam/` and section 2, restore the baseline or boundary document, remove anything
   else attached or inline **except AWSDenyAll**, then retry the cleanup. The platform will not
   repair the baseline itself.
4. `requarantined` (with `requires_manual`): the role is contained. Read `cause` and the audit
   row, compare the role with section 2, wait a few minutes for IAM propagation, and only then
   retry the cleanup. `uncertain`: assume the role may be permissive. As an administrator,
   attach AWSDenyAll by hand if it is not attached, confirm it with
   `aws iam list-attached-role-policies --role-name cal-d4-lab`, investigate, and retry the
   cleanup only once the role matches section 2. `pre_state_unknown`: AWSDenyAll stays; decide
   by hand whether it predates the experiment before removing it. Cause `ownership_pending`:
   not manual; CloudTrail has not settled yet, retry the cleanup after `ownership.retry_after`.
   Cause `ownership_ambiguous`: someone else attached or detached AWSDenyAll, or a platform
   write has no request id to match; follow the run's `recovery` steps (section 5c).
5. If the platform cannot reach AWS at all, an administrator can do the same by hand, in this
   order only: `aws iam delete-role-policy --role-name cal-d4-lab --policy-name cal-d4-marker`;
   confirm `aws iam list-role-policies --role-name cal-d4-lab` no longer lists it and
   `aws iam get-role-policy --role-name cal-d4-lab --policy-name cal-d4-marker` answers
   `NoSuchEntity`; confirm only `cal-d4-baseline` and AWSDenyAll are attached; only then
   `aws iam detach-role-policy --role-name cal-d4-lab --policy-arn arn:aws:iam::aws:policy/AWSDenyAll`.
   Never detach or delete `cal-d4-baseline`. Then run the platform cleanup once more to record it.

## 5c. The response: `quarantine_iam_role`

The scenario's `response` section names it, with no parameters; the schema refuses any other
action, any parameter or another verification check for a cloud scenario, and refuses this
action for any other scenario. It runs through the platform's response engine like every other
action (recommendation, request, preview, approval, execution, verification, rollback, audit,
risk), with the adapter `aws_iam_quarantine` (`backend/app/response/aws_adapter.py`).

**What it acts on.** The lab role `/cal-d4/cal-d4-lab` and the AWS-managed `AWSDenyAll`, as
`cal-d4-responder` (whose policy allows attaching and detaching only that ARN). Reads and probes
are made as `cal-d4-monitor` and the lab role. Nothing comes from a request body: the response's
target (role, policy, principal, masked account, authorization, run and the incident's
`iam_policy_changed` event ids) is fixed when it is requested and bound into the approval
fingerprint, so an approval is for exactly that.

**Before it can be requested or approved** (409 otherwise, no AWS write):
- `AWS_LAB_ENABLED` and `AWS_LIVE_OPERATIONS` are true (off by default; with either off no AWS
  client is even created);
- the incident's evidence holds a successful `iam_policy_changed` on the lab role;
- the lab role exists, holds `cal-d4-marker`, has the expected baseline and nothing unexpected,
  and AWSDenyAll is not attached (`already_quarantined`: someone else's, never ours to own).

**Approval.** At least one approver, by `POST /api/v1/responses/{id}/approve` with a reason.
The approver must not be the requester, the operator who started the run, or the admin who
granted the experiment authorization; the admin override does not apply. A plan approval never
approves it: it stays waiting for its own decision. At approval, the run must be finished and the
latest run of the lab, its authorization active, and STS must report the monitor role in the
authorization's account and region.

**Execution.** The decision (approval, the resource lock) is recorded under the engine's
decision lock; the execution itself then runs under the lab role lock (*Serialization* below),
not the decision lock, so IAM polling never holds up other decisions. Inside the role lock the
response is checked again: still `approved`, never executed before (a duplicate, such as a
retried background job, does nothing), the run, authorization and identity still valid, and the
role still the baseline plus the marker without AWSDenyAll; a refusal fails the response before
any write. The state is then captured (attached and inline policy names, whether AWSDenyAll and
the marker are attached, the probes, `captured_at`); if that fails nothing is attached. The role
is read again just before `AttachRolePolicy` (`read_before_at`), and the attach is recorded in
the run's write ledger with its AWS request id. A successful call is **not** taken as proof that
the AWSDenyAll there is the platform's (IAM's attach succeeds even if it was already attached);
CloudTrail decides that later. An error from the attach fails the response with its outcome unknown.

**Verification** (`lab_role_quarantined`): as the monitor, AWSDenyAll listed on two consecutive
reads (IAM propagation), then the lab role's own probes P1, P2 and P3 all denied. Probes still
allowed: `failed` (AWSDenyAll is kept). Reads or probes erroring: `inconclusive`. Only `verified`
lowers the risk score (the existing `verified_response` factor, -20). The result records
`checked_at` and what was observed: **`verified` is a point-in-time fact**, not a live state.

**Re-checking the current state** (`POST /api/v1/responses/{id}/reverify`, an operator or
approver, for a `verified` or `inconclusive` quarantine): the same verification, read-only, now.
It needs no active authorization (nothing is written) but STS must still report the authorized
account and region. The status becomes what is true now (`verified`, `failed` if AWSDenyAll was
removed outside the platform, `inconclusive` if AWS cannot be read); every earlier check stays in
the response's attempts with its own `checked_at`, so history and the current state are both
visible. A status change reassesses the incident's risk (trigger `response_reverified`).

**Rollback** (`POST /api/v1/responses/{id}/rollback`, an approver, with a reason, authorization
active): refused while any run of the lab needs manual recovery or an ownership re-check, without a
captured pre-state that is a recorded true/false (`rollback_state_unknown`), while ownership is still
settling (`ownership_pending`), and when it is not established (`ownership_not_established`: ambiguous,
or unknown); each refusal changes nothing, **the marker included**. Ownership is decided **once**,
before anything is recorded or changed, and the rollback acts on that same decision: a CloudTrail
error after it can neither stop the rollback half-way nor flip it. (On a refusal, the run's cleanup
is what removes the marker, keeping AWSDenyAll.) A rollback never restores the captured
state literally, because that state contains `cal-d4-marker`: lifting the quarantine while the
marker is there would give its permission back. It runs the cleanup state machine of section 5b,
in this order:
1. delete `cal-d4-marker` and prove its absence (two consecutive reads);
2. verify `cal-d4-baseline` and the boundary are unchanged and nothing else is attached or inline;
3. only then detach AWSDenyAll, and only if the pre-state says it was not attached before **and**
   ownership is established (`owned`); otherwise it stays;
4. verify, as the monitor on two consecutive reads, that the role is the baseline with no inline
   policy (AWSDenyAll exactly as before the response) and that the probes match (BASELINE: P2,
   the marker's permission, denied; or all denied if AWSDenyAll stays).
If step 1 or 2 fails, nothing is detached. A rollback that detached AWSDenyAll schedules the run's
ownership re-check (below), like a cleanup that lifts it. Any failure after a detach fails closed (AWSDenyAll re-attached and verified
as the monitor and with probes, or `uncertain`). Every failed rollback ends `rollback_failed`
with `requires_manual`, the `cleanup_stage`, the `ownership` evidence and `recovery` steps; a
`rollback_failed` quarantine blocks new runs (below).

**Ownership of AWSDenyAll** (`backend/app/cloud_lab/ownership.py`). Whether an attached
AWSDenyAll is the platform's is never inferred from a timestamp or from a successful
`AttachRolePolicy`. Instead:
- every AWSDenyAll write by the platform (response, rollback, cleanup, fail-closed re-attach) is
  recorded as two `aws.quarantine_write` audit rows on the run: the intent, before the call, and
  the outcome with the AWS request id (or the error code). A call without an answer (a timeout)
  has no request id: it is *unidentified*;
- ownership is decided from CloudTrail Event history (us-east-1): every `AttachRolePolicy` and
  `DetachRolePolicy` of AWSDenyAll on `cal-d4-lab` from 60 s before the run's pre-flight
  (`checked_at`) until now;
- `owned`: every such event is one of the platform's recorded request ids, every answered
  platform write is there, and no platform write is unidentified. Only then may cleanup or a
  rollback detach it;
- `pending`: the last platform write is younger than `AWS_OWNERSHIP_SETTLE_SECONDS` (default 900,
  300 to 3600; CloudTrail delivers events within about 15 minutes), or CloudTrail cannot be
  read. Nothing is detached; retry later (not manual). A CloudTrail error that does not go away
  (for example `AccessDenied` on `LookupEvents` because the monitor's policy or the region
  condition is wrong) keeps the verdict `pending` on every retry: AWSDenyAll stays attached and
  new runs stay blocked, which is safe, but nothing escalates it to manual. If a retry keeps
  reporting "CloudTrail could not be read", check the monitor role's `cloudtrail:LookupEvents`
  permission in `us-east-1` (section 8) instead of retrying;
- `ambiguous`: an event by another principal, a platform write missing from CloudTrail after the
  settle time, or an unidentified write. Nothing is detached; a person decides (manual), using the
  `foreign`, `missing` and `unidentified` evidence and the recorded request ids;
- `none`: the platform made no AWSDenyAll write in the run. Any AWSDenyAll is someone else's.
  Except after a crash: the ledger's two rows are only flushed into the request's transaction and
  committed after the AWS call, so a backend that stops after `AttachRolePolicy` succeeded but before
  that commit loses both rows. A quarantine response with an execute attempt that may have reached
  AWS (unfinished, `interrupted`, succeeded, or failed for any reason but a refusal made before the
  call) and an empty ledger is therefore `ambiguous`, never `none`: AWSDenyAll stays, it is never
  called someone else's, and the run needs a person (`requires_manual`).

**Ownership re-check after a lift.** `owned` is decided from what Event history shows *at that
moment*, and Event history can lag about 15 minutes: an `AttachRolePolicy` or `DetachRolePolicy` of
AWSDenyAll by someone else in the last minutes before the decision may not be visible yet, so the
platform could lift a quarantine that someone else also wanted. So every lift (a cleanup or a
rollback that detached AWSDenyAll) records `summary.ownership_recheck` on the run, due one settle
period after the detach:
- until it is confirmed, the lab is blocked (`recovery_required`: no new run, no new response);
- `POST /api/v1/runs/{id}/cleanup` after the due time performs it (before that: 409
  `ownership_recheck_pending`, no AWS call). It runs the same ownership check over the whole window,
  now complete up to the detach;
- `owned` -> `confirmed`, the lab is free again; still settling or CloudTrail unreadable -> stays
  `due`, nothing changed;
- a foreign, missing or unidentified write -> `failed`: the platform **puts AWSDenyAll back**
  (fail-closed: as the responder, verified as the monitor and with probes; recorded in the ledger
  as `by: recheck`) and the run needs a person (`ownership_recheck_failed`, with `recovery` steps).
  Once the owner has decided (and, if it is not needed, detached AWSDenyAll by hand), a cleanup that
  verifies the baseline without lifting anything marks the re-check `resolved`.

**Serialization.** One platform operation on the lab role at a time: a run's pre-flight and
registration, a response's execution, a rollback, a re-check and a cleanup take the lab's role
lock. A request that finds it held gets 409 `lab_role_busy` (nothing changed); an approved
execution waits up to 600 s for it, and the automatic cleanup waits too. The lock is in-process:
the backend runs as one process (see *Limitations*).

**An AWSDenyAll the platform did not attach.** Attached before a run: pre-flight refuses the run.
Attached during a run with no platform write (for example by an operator containing the role by
hand, or while the platform refused to execute its response): a response cannot be requested or
executed (`already_quarantined`), and cleanup removes the marker, verifies the baseline and leaves
AWSDenyAll attached (`restored`, `independent_quarantine: true`, with `recovery` steps telling the
owner to detach it when done). The next run's pre-flight refuses until it is gone. Attached by
someone else *next to* a platform attach: ownership is `ambiguous` (above). The platform never
attaches a new AWSDenyAll in cleanup when nothing was lifted.

**Limitations.**
- The role lock serializes the platform's own operations in one backend process; it cannot stop a
  person or another tool changing the role. Those changes are caught by the ownership check
  (CloudTrail) and the re-reads, not prevented.
- Ownership depends on CloudTrail Event history being complete for the window; an attach whose
  event is delayed beyond the settle time is reported `ambiguous` (safe: nothing is detached).
- A write by someone else in the last ~15 minutes before an `owned` decision may be invisible
  then. It is caught by the ownership re-check after the lift, which puts AWSDenyAll back; between
  the lift and the re-check (one settle period) the role is at the baseline without AWSDenyAll.
- The window starts 60 s before the run's pre-flight (IAM reads lag writes). A run started within a
  minute of the previous run's lift therefore finds that lift (and the previous attach) in its
  window, not in its own ledger: its ownership is `ambiguous` and a person must decide. Safe
  (nothing is detached), but wait a few minutes between runs.
- A rollback or cleanup within the settle time after the platform's attach is refused or kept;
  lifting the quarantine therefore takes at least `AWS_OWNERSHIP_SETTLE_SECONDS`.
- `verified` is the result of the last check only; it is not re-checked automatically. Use
  `reverify` before relying on it.
- A CloudTrail error that persists keeps ownership `pending` indefinitely (AWSDenyAll attached,
  runs blocked, not escalated to manual): see *pending* above.

**Cleanup and runs.** A 'restored' cleanup marks the run's applied quarantine responses
`reverted` (with the cleanup's verified result); the risk factor then shows 0 points. While a
quarantine is `executed`, `verified`, `inconclusive` or `rollback_failed`, no new AWS IAM lab run
can start (`recovery_required`), and cleanup waits while one is being executed. The Phase 3 gate
is unchanged: a run whose cleanup needs a person blocks new runs and rollbacks until a later
cleanup of that run reaches `restored`.

**Audit.** `response.requested`, `response.approved` (with the reason and who requested, ran and
authorized), `response.executed`, `response.verified` / `failed` / `verification_inconclusive`,
`response.rollback_requested`, `response.rolled_back` / `rollback_failed`, `response.reverted`,
and each attempt with what was sent and found. None holds an account id or an ARN.

## 6. Creating the IAM resources (performed by the user, not yet done)

CloudAttackLab creates nothing in AWS. Do this yourself, as an administrator of the
**sandbox** account only, after the simulator check of section 8 (*before creating*) passes.
Fill `${ACCOUNT_ID}` and `${OPERATOR_PRINCIPAL_ARN}` in a private copy of the templates, never in
the repository: `python backend/scripts/aws_iam_simulation_plan.py render ...` (section 8)
writes that copy to a folder outside the repository, under `policies/`.

1. Customer-managed policies at path `/cal-d4/`: `cal-d4-lab-boundary`, `cal-d4-baseline`,
   `cal-d4-platform-boundary`.
2. Roles `cal-d4-monitor`, `cal-d4-scenario`, `cal-d4-responder`, each at path `/cal-d4/`, with
   trust `cal-d4-platform-trust.json`, permissions boundary `cal-d4-platform-boundary`, one
   inline policy (`cal-d4-<role>-policy.json`) and the default maximum session duration (1 hour).
   Attach no managed policy to them.
3. Role `cal-d4-lab` at path `/cal-d4/`, trust `cal-d4-lab-trust.json`, permissions boundary
   `cal-d4-lab-boundary`, tag `cloudattacklab:lab=true`; then attach `cal-d4-baseline`. Add no
   inline policy. (Create it after `cal-d4-monitor`: its trust policy names that role.)
4. Give the operator principal `operator-assume-policy.json` (assume the three platform roles,
   nothing else here). With IAM Identity Center, the principal is the permission set's role
   (`arn:aws:iam::<account>:role/aws-reserved/sso.amazonaws.com/.../AWSReservedSSO_<set>_<id>`):
   its policies cannot be edited on the role itself, so add `operator-assume-policy.json` as the
   permission set's **inline policy** in IAM Identity Center, and use that role ARN (not an
   `sts` assumed-role session ARN) as `${OPERATOR_PRINCIPAL_ARN}`. `render` refuses session ARNs.
5. Run the simulator check of section 8 (*after creating*), and read the trust policies back
   (`aws iam get-role`) against the templates.

`cal-d4-marker.json` is for reference only: the scenario writes it; do not create it.
Regenerate the templates after changing `backend/app/cloud_lab/policies.py`:
`python backend/scripts/export_aws_iam_templates.py` (a test fails if they differ).

**To remove everything** after the demonstration: detach `cal-d4-baseline` (and AWSDenyAll, if
attached) from `cal-d4-lab`, delete its inline policies, remove its boundary and delete it; delete
the three platform roles' inline policies, their boundaries and the roles; delete the three
customer-managed policies; remove `operator-assume-policy` from the operator principal.

## 7. AWS credentials and the opt-in Compose override

The default `docker-compose.yml` has no AWS access at all: the default backend image does not
even contain the AWS SDK. AWS access needs the override, named explicitly:

```
docker compose -f docker-compose.yml -f docker-compose.aws.yml up -d --build backend
```

It builds the backend with `WITH_AWS=true` (installs the pinned `backend/requirements-aws.txt`)
as a separate image, `cloudattacklab-backend-aws`, always built locally (`pull_policy: build`, so
it is never pulled from a registry). The default image, `cloudattacklab-backend`, is never
replaced: a later plain `docker compose up` runs the default image, without the AWS SDK and
without any `AWS_*` setting. The override passes the `AWS_*` settings of section 1 from `.env`
(every switch defaults to off), sets
`AWS_EC2_METADATA_DISABLED=true`, and mounts **one host folder read-only** at `/run/aws`
(`AWS_LAB_CONFIG_DIR`, no default: Compose stops if it is unset; the folder must already exist).

That folder holds only:
- `config`, with a `[profile cal-d4]` section naming the region (one of `AWS_ALLOWED_REGIONS`);
- optionally `credentials`, with a `[cal-d4]` section holding **short-lived** credentials of the
  operator principal (access key, secret and session token, for example exported from an
  IAM Identity Center session). They expire on their own; refresh the file on the host.

Keep it out of the repository, `chmod 700` the folder and `chmod 600` the files. Never put an
access key, secret or token in `.env`, `docker-compose*.yml`, the database or evidence. The
operator principal behind the profile should be allowed nothing but `operator-assume-policy.json`
(and, separately, the read-only simulator calls). The read-only mount means the backend cannot
refresh an IAM Identity Center token itself: an expired session simply makes AWS calls fail.

`BotoAwsClients` refuses to create any AWS client while:
- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, container or web-identity
  credential variables are set, or `AWS_EC2_METADATA_DISABLED` is not `true`;
- botocore's legacy sources are present: `AWS_CREDENTIAL_FILE` or `BOTO_CONFIG` is set, or
  `~/.boto` or `/etc/boto.cfg` exists (botocore would read them after the profile);
- `AWS_LAB_PROFILE` is empty or names a profile in neither file;
- that profile, or a `source_profile` it chains to, sets `web_identity_token_file`,
  `credential_source`, `credential_process`, `sso_session` or `sso_start_url`, or the chain ends in a
  profile holding no access key (botocore would then look elsewhere);
- after creating the session: botocore's chosen credential provider is not one of
  `shared-credentials-file`, `config-file` or `assume-role` (a role whose source profile holds
  keys). Reading which provider was chosen makes no network call (an assumed role is resolved
  lazily).
These checks read only variable, section, key and provider names, never a value or a path into a
message, and all of them run before any network call. The readiness check uses the same functions
(`credential_problems`, `profile_problems`, `session_credential_problems`). So an IAM Identity
Center (SSO) profile is not accepted in the profile folder: export the session's short-lived keys
into `credentials` instead (the read-only mount has no SSO token cache anyway).

**Shell variables win over `.env`.** When Compose fills in `docker-compose.aws.yml`, a variable
exported in the shell that runs `docker compose` takes precedence over the same variable in
`.env`. An `AWS_LIVE_OPERATIONS=true` left exported in a shell therefore switches live operations
on even if `.env` says `false`. Before starting, list the names only: `env | grep -o '^AWS_[A-Z_]*'`,
and `unset` anything unexpected. Static key variables (`AWS_ACCESS_KEY_ID` ...) are not passed into
the container by the override at all.

**Readiness check (no AWS call).** Inside the backend container:

```
docker compose -f docker-compose.yml -f docker-compose.aws.yml exec backend python -m app.cloud_lab.readiness
```

It reports, without printing any value: both switches; exactly one allow-listed account; a region;
the three role ARNs; no other credential source (environment, container, instance metadata, legacy
boto files); boto3 at the pinned version; the profile files present, readable and **not writable**
by the backend; the profile named, found, naming a region, free of web-identity, `credential_source`,
`credential_process` and SSO settings and ending in static keys (through its `source_profile`
chain); the credential provider botocore actually chooses for it;
and, as warnings, long-lived keys, world-readable files and a short ownership settle time. It exits 1
unless every required check passes. It cannot tell whether the roles exist or are right.

## 8. Checking the templates with the IAM policy simulator

The simulator's calls are read-only (`iam:SimulateCustomPolicy`, `iam:SimulatePrincipalPolicy`):
they create, change and delete nothing. CloudAttackLab never runs them; a script writes them for
you to review and run, and then compares your saved answers with the expected decisions offline.

```
python backend/scripts/aws_iam_simulation_plan.py render --account-id <12 digits> \
    --operator-principal-arn <your operator role ARN> --out ~/cal-d4-sim   # outside the repository
bash ~/cal-d4-sim/simulate-before-create.sh    # before section 6: documents passed inline
python backend/scripts/aws_iam_simulation_plan.py check --out ~/cal-d4-sim
bash ~/cal-d4-sim/simulate-after-create.sh     # after section 6: the roles as created
python backend/scripts/aws_iam_simulation_plan.py check --out ~/cal-d4-sim
```

`render` refuses a folder inside the repository (the files hold the account id). The cases cover
each platform role (allowed and denied, with `iam:PolicyARN` and `aws:RequestedRegion` context),
a responder wrongly given `AdministratorAccess` (the platform boundary must still deny), and the
lab role's probes in the baseline, marker and quarantined states. `check` prints only case ids
and decisions, and exits 1 on any difference or missing answer.

**Which run covers which cases.** `simulate-before-create.sh` runs all 61 cases with
`simulate-custom-policy`, passing the documents inline. `simulate-after-create.sh` runs the 49
cases whose principal exists as a role (the three platform roles and `cal-d4-lab` in its baseline
state) with `simulate-principal-policy`. The other 12 can only be checked before creation, because
they describe states that must never exist in the account as a standing configuration: the lab
role with `cal-d4-marker` (4 cases), the lab role quarantined (4), and a responder wrongly given
`AdministratorAccess` (4). They run against the same documents that are created, so the
before-creation run is the check for them.

What the simulator does not cover: trust policies (read them back after creation), SCPs and
resource policies of the account, and `sts:AssumeRole`, which the target role's trust policy also
decides. The controlled live test (`docs/aws-live-test-checklist.md`) covers those.

## 9. Security limitations (local implementation)

- IAM cannot restrict `iam:PutRolePolicy` / `iam:DeleteRolePolicy` to the policy name
  `cal-d4-marker`; the code enforces it, and the lab boundary caps any inline policy.
- `cloudtrail:LookupEvents` cannot be limited to a resource; it is limited to `us-east-1`. The
  monitor can read every management event in that region's Event history of the sandbox account.
- The platform roles trust the operator's principal: anyone who can act as that principal can act
  as the platform roles. Use a dedicated principal, in a dedicated sandbox account.
- The profile folder is read-only to the backend but readable by it; the backend process holds
  the base credentials and assumed-role credentials in memory.
- The templates and decisions have been checked only by a local evaluator so far; nothing has
  been run against AWS. The first live run must confirm the CloudTrail `awsRegion` of IAM events
  and the lab role's probe results.
