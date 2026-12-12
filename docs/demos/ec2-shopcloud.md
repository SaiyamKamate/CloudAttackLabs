# Demonstration 3: demonstrations 1 and 2 against ShopCloud on AWS EC2

Record of the mini-project's third demonstration (milestone M3): the two local scenarios, run against a ShopCloud deployed on an AWS EC2 instance and connected to CloudAttackLab as the **registered target** `shopcloud-ec2`.

**Status: executed on 9 December 2026.** Both runs completed. Every statement below comes from the two run reports exported from the platform; anything they do not record is listed in [section 6](#6-what-these-reports-do-not-record).

| Run | Evidence |
|---|---|
| D1, `authentication_abuse` | [report-authentication_abuse-4809316c-8e57-4e68-8356-0a9178f5a800.json](../../evidence/m3/report-authentication_abuse-4809316c-8e57-4e68-8356-0a9178f5a800.json) |
| D2, `unauthorized_resource_access` | [report-unauthorized_resource_access-e0a26f13-1f0a-4cde-8bcc-5c4d229036bc.json](../../evidence/m3/report-unauthorized_resource_access-e0a26f13-1f0a-4cde-8bcc-5c4d229036bc.json) |

The deployment, hardening, tunnel and teardown steps are in [docs/aws-ec2-shopcloud.md](../aws-ec2-shopcloud.md).

## 1. Summary

| | D1: authentication abuse | D2: unauthorized resource access |
|---|---|---|
| Lab | `shopcloud-ec2 (external)` (registered target `shopcloud-ec2`) | same |
| Run | `4809316c-8e57-4e68-8356-0a9178f5a800`, `completed` | `e0a26f13-1f0a-4cde-8bcc-5c4d229036bc`, `completed` |
| Traffic | 20 wrong logins for `lab_user`: 20 × HTTP 401 | `lab_restricted` logged in (200), then 8 × `GET /api/orders`: 8 × HTTP 403 |
| Events | 20 `authentication_failure` | 8 `authorization_denied` + 1 `authentication_success` (the scenario's own login) |
| Detection | `repeated_failed_logins` (10 in 60 s) | `repeated_access_denied` (5 in 60 s) |
| Risk (model 2.0) | 60, high | 46, medium |
| Response | `temporary_rate_limit` approved, executed and **verified**, then **rolled back** | none applied |
| Risk at export | 60 (the rolled-back response no longer counts) | 46 |
| Post-run verification | none defined for this scenario | `access_remains_denied` **passed** (403) |
| Scenario cleanup | **not run** | **not run** |

## 2. Setup, as recorded

- **Target.** The registered target `shopcloud-ec2`, criticality `medium`. Its lab is `shopcloud-ec2 (external)`, environment `external`, status `running` at export.
- **Address used.** Both scenario scripts sent their traffic to `http://127.0.0.1:8090` (`script_summary.target`). That is the local end of the connection to the EC2 instance.
  - The deployment guide recommends `127.0.0.2:8090`, so that the local standalone ShopCloud can keep `127.0.0.1:8090`. This run used `127.0.0.1:8090` instead. That only works while nothing else on this machine listens there.
  - The reports do not record how the connection was made (section 6).
- **Telemetry path.** The registered-target path: the alerts' evidence references start with `integration:shopcloud:`, so the events came from ShopCloud's **signed event feed**, not from Docker logs.
- **Source address observed.** Every event came from `172.18.0.1`, a private address. It is most likely the Docker bridge gateway on the instance. It is recorded as observed; nothing in the platform depends on its value.
- **Who acted.** The D1 response was approved (`decided_by`) by the user `admin`. Its rollback is recorded in the risk explanation as "reverted by rollback by admin".
- **How the reports were made.** These are the platform's own run reports (`report_version` 1.0), exported at 16:00:32 UTC (D1) and 15:58:10 UTC (D2). They are not the output of `tools/run_local_demo.py`.

## 3. D1: authentication abuse

**Run.** `authentication_abuse` 1.0.0, parameters `username lab_user, attempts 20, interval_seconds 1`.
- Started 15:39:33 UTC, finished 15:40:09 UTC (35.6 s), status `completed`, no error.
- Script summary: `attempts_sent 20, unauthorized_401 20, rate_limited_429 0, other 0, errors 0`.

**Telemetry.** 20 events, all `authentication_failure`. The expected minimum was 10 (`met: true`).

**Detection.**
- Alert `285b6006-a4be-4f1e-8995-9344912c1e22`, rule `repeated_failed_logins`, severity medium.
- "20 authentication_failure events from source_ip=172.18.0.1 within 30s (threshold 10 in 60s)."
- The threshold was crossed at 15:39:48.198 UTC. Detection latency was 20.9 s, because detection runs at the end of the run.

**Incident.** `c62328f9-8ee0-4f67-9e64-7e9f1a83cc1f`, correlation key `run:4809316c…|resource:shopcloud|ip:172.18.0.1`, status `closed` at export.

**Risk (model 2.0).**

```
Risk score: 60 out of 100.   Level: high.
+40: the highest alert severity is medium.
+20: 10 event(s) over the detection threshold of 10 (2 points each, at most 20).
+0: 0 additional correlated alert(s).
+0: the asset criticality of target 'shopcloud-ec2' is medium.
+0: no event arrived after the incident was opened within the last 15 minutes.
+0: a response action (temporary_rate_limit) was verified as working, but it was reverted by rollback by admin,
    so it no longer lowers the score (it gave -20 while it was applied).
```

The score was 60 before the response, 40 while the verified rate limit was applied, and 60 again after the rollback. These are the same values as the local demonstration 1.

**Response.** `7236e2d4-b663-4812-b712-a4fff77f56be`, `temporary_rate_limit` with `max_attempts 5, window_seconds 60`.

| Step | Time (UTC) |
|---|---|
| Requested | 15:51:32.985 |
| Approved by `admin` | 15:51:43.169 |
| Executed | 15:51:44.304 |
| Verified | 15:51:48.427 |

**Verification `login_returns_429`.** Passed: 7 deliberately wrong logins for `lab_user` were answered `[401, 401, 401, 401, 401, 429, 429]`, so both attempts beyond the limit were blocked. No real password was sent.

**Rollback.**
- The response's status is `rolled_back`. In this platform that status means an explicit rollback undid the action **and the restored state was verified**. A failed check would have left `rollback_failed` instead.
- The report gives no rollback timestamp or rollback result. The rollback happened between the verification (15:51:48) and the export (16:00:32).

**Scenario cleanup.** Not run (`cleanup.status: not_run`). The run stays `completed`, not `cleaned_up`.

## 4. D2: unauthorized resource access

**Run.** `unauthorized_resource_access` 1.0.0, parameters `username lab_restricted, attempts 8, interval_seconds 1, verification_check access_remains_denied`.
- Started 15:55:20 UTC, finished 15:55:37 UTC (17.0 s), status `completed`, no error.
- Script summary: `login_status 200, attempts_sent 8, denied_403 8, granted_200 0, other 0, errors 0, access_control_failed false`, for resource `GET /api/orders`.

**Telemetry.** 9 events:
- 8 `authorization_denied` (the expected minimum was 5, `met: true`);
- 1 `authentication_success`, the scenario's own login as `lab_restricted`.

**Detection.**
- Alert `63710270-8666-4543-87cb-e9bc9396a980`, rule `repeated_access_denied`, severity medium.
- "8 authorization_denied events from username=lab_restricted, raw.path=/api/orders within 10s (threshold 5 in 60s)."
- The threshold was crossed at 15:55:27.333 UTC. Detection latency was 8.9 s.

**Incident.** `cbc4000d-681d-41da-8a66-f9f5be5725b0`, correlation key `run:e0a26f13…|resource:shopcloud|ip:172.18.0.1`, status `open` at export.

**Risk (model 2.0).**

```
Risk score: 46 out of 100.   Level: medium.
+40: the highest alert severity is medium.
+6: 3 event(s) over the detection threshold of 5 (2 points each, at most 20).
+0: 0 additional correlated alert(s).
+0: the asset criticality of target 'shopcloud-ec2' is medium.
+0: no event arrived after the incident was opened within the last 15 minutes.
```

This is the same score as the local demonstration 2.

**Post-run verification `access_remains_denied`.** Passed: after the run, `lab_restricted` could still log in (200), and `GET /api/orders` was still refused with 403.

**Response.** None (`responses: []`). The `suspend_test_account` response that the local demonstration 2 used was **not** exercised against EC2: no account was suspended, so no rollback was needed.

**Scenario cleanup.** Not run (`cleanup.status: not_run`). The run stays `completed`.

## 5. Response rollback is not scenario cleanup

These are two different operations. In this demonstration **only the first one** was used, and only for D1.

| | Response rollback (D1: done) | Scenario cleanup (D1 and D2: not run) |
|---|---|---|
| Call | `POST /responses/{id}/rollback` with a reason (approver) | `POST /runs/{id}/cleanup` (operator) |
| Acts on | One response action: here the D1 rate limit | The whole run: the scenario's cleanup steps. `authentication_abuse` has `disable_rate_limit` and `reset_target_state`; `unauthorized_resource_access` has `reset_target_state`. `reset_target_state` is ShopCloud's `POST /lab/reset`, which turns the rate limit off, clears tokens, re-enables every account and restores the seed data |
| Checks | The restored state is verified before the status becomes `rolled_back` | A baseline check is recorded for any response still applied, which then becomes `reverted` |
| Needs an active authorization on a registered target | Yes | No |
| Status afterwards | Response `rolled_back`; the run is unchanged (`completed`) | Run `cleaned_up` |

What this leaves on the EC2 ShopCloud, as far as the reports show:
- the D1 rate limit was undone and that was verified (`rolled_back`);
- D2 changed no ShopCloud setting;
- because no cleanup ran, ShopCloud's data was **not** reset through `/lab/reset`. For example, sessions opened by the scenarios' logins may still exist. That is harmless for a lab, and cleanup stays available later (it needs no authorization). It was deliberately not run as part of this record.

## 6. What these reports do not record

The two run reports are the only evidence of this demonstration. They **do not** show the following. Nothing in this runbook claims any of it, except where noted.

- **Requester and separation of duties.** The reports name only the approver (`admin`) of the D1 response, not who requested it. The platform's approval record, checked on 12 December 2026, settles this. The D1 `temporary_rate_limit` response was **requested and approved by the same user, `admin`**, through the platform's **audited admin override**. The decision is recorded as `overridden` (role admin) at 15:51:43 on 9 December 2026, with the recorded reason "ytv". It was **not** approved by a second user. This demonstration therefore does not show separation of duties: the override bypassed it, and the platform recorded the bypass. The approval by a second user in the local demonstrations 1 and 2 is unaffected.
- **A second verification** (`reverify`) of the D1 response.
- **The audit trail** of the response, and the time and result of the rollback.
- **The experiment authorization** (who granted it, its scenarios, run budget and expiry), and whether it was revoked afterwards.
- **The AWS side:**
  - the security group's rules (no inbound, IPv4-only egress);
  - what listened on the instance;
  - an outside reachability check;
  - a request ID found in ShopCloud's own log on the instance;
  - the baseline confirmed on the instance (rate limit off, accounts enabled);
  - how the tunnel was opened and when it was stopped.
- **The `suspend_test_account` response on EC2** (D2 had no response).

To add any of these, record it separately as an observation without identifiers (no account, instance, security-group or volume IDs, public IPs or ARNs).

## 7. Evidence and redaction check

- The reports are stored unmodified in [`evidence/m3/`](../../evidence/m3/).
- Both are valid JSON. The scans of [aws-ec2-shopcloud.md section 11.2](../aws-ec2-shopcloud.md#112-check-the-evidence-before-anything-is-committed) were run on 9 December 2026:
  - **Pattern scan:** `nothing found` for both reports, this runbook and the demo index.
  - **Known-secret scan (`--secrets-stdin`):** nothing found. It checked 10 secret values: the instance's `LAB_CONTROL_TOKEN` and `INTEGRATION_KEY`, read over SSH from `~/shopcloud-deploy/.env`, and the local platform, ShopCloud and demo-user secrets. `INTEGRATION_INSTANCE_ID` was left out because it is an identifier.
- The identifiers they contain are platform UUIDs (lab, runs, alerts, incidents, events, the response) and the private address `172.18.0.1`. They contain no AWS account, instance or other resource IDs, no public addresses, and no tokens, cookies or passwords. The one `password` field is the placeholder "deliberately wrong (never a real one)".

## 8. Repeating the demonstration

- Deploy and connect the target as in [docs/aws-ec2-shopcloud.md](../aws-ec2-shopcloud.md), sections 4–10.
- To record the parts listed in section 6 as well, use the driver's registered-target mode as two different users. It runs pre-flight checks, a second verification, the rollback or cleanup, and a check that nothing is left applied, all while the authorization is active:

  ```bash
  # WSL · no AWS
  export CAL_DEMO_LAB="shopcloud-ec2 (external)" SHOPCLOUD_URL=http://127.0.0.2:8090   # the registered URL
  ~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py lab
  ~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py d1
  ~/.venvs/cloudattacklab/bin/python tools/run_local_demo.py d2
  ```

  `SHOPCLOUD_URL` must be the URL the target is registered with. For the target used on 9 December that is `http://127.0.0.1:8090`, and the local standalone ShopCloud must then be stopped.
- Finish every rollback and cleanup **before** revoking the authorization and stopping the tunnel ([aws-ec2-shopcloud.md section 11](../aws-ec2-shopcloud.md#11-run-the-demonstrations-then-close-down-in-this-order)).
