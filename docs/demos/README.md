# Mini-project demonstrations

| # | Demonstration | Runbook | Status | Evidence |
|---|---|---|---|---|
| 1 | Local ShopCloud: authentication abuse (brute-force login) | [local-authentication-abuse.md](local-authentication-abuse.md) | Executed end to end on 2 December 2026 | [demo1-authentication-abuse-20261202T163148Z.json](evidence/demo1-authentication-abuse-20261202T163148Z.json) |
| 2 | Local ShopCloud: unauthorized resource access, with the `suspend_test_account` response | [local-unauthorized-resource-access.md](local-unauthorized-resource-access.md) | Executed end to end on 2 December 2026 (second attempt; the first exposed a plan defect, now fixed) | [demo2-unauthorized-resource-access-20261202T163548Z.json](evidence/demo2-unauthorized-resource-access-20261202T163548Z.json), [demo2-first-attempt-plan-defect-20261202.json](evidence/demo2-first-attempt-plan-defect-20261202.json) |
| 3 | AWS EC2 ShopCloud as a registered target: `authentication_abuse` with the `temporary_rate_limit` response (verified, then rolled back), and `unauthorized_resource_access` (detected; no response applied) | [ec2-shopcloud.md](ec2-shopcloud.md), deployment in [../aws-ec2-shopcloud.md](../aws-ec2-shopcloud.md) | **Completed** on 9 December 2026 (M3). Scenario cleanup was not run for either run | [report-authentication_abuse-4809316c-8e57-4e68-8356-0a9178f5a800.json](../../evidence/m3/report-authentication_abuse-4809316c-8e57-4e68-8356-0a9178f5a800.json), [report-unauthorized_resource_access-e0a26f13-1f0a-4cde-8bcc-5c4d229036bc.json](../../evidence/m3/report-unauthorized_resource_access-e0a26f13-1f0a-4cde-8bcc-5c4d229036bc.json) |
| 4 | AWS IAM policy change via CloudTrail | [../aws-iam-lab.md](../aws-iam-lab.md), live steps in [../aws-live-test-checklist.md](../aws-live-test-checklist.md) | **Implemented locally, not run in AWS.** Code, IAM templates and safety controls are covered by automated tests with simulated AWS; no AWS resources exist and no live run has been made | — (no live evidence yet) |
| TC3 | Local test container: suspicious container activity (`suspicious_container_activity`), with the `stop_container` response (verified, then rolled back) | [local-suspicious-container-activity.md](local-suspicious-container-activity.md) | **Demonstrated with logged-in users** on 12 December 2026: `demo-operator` requested, `demo-approver` approved. Detected from Docker telemetry; Falco was disabled. Scenario cleanup was not run | [report-suspicious-container-activity-642b5893-f13a-4d69-8bfa-5d9e5736af64.json](evidence/report-suspicious-container-activity-642b5893-f13a-4d69-8bfa-5d9e5736af64.json), [screenshot](../images/demos/tc3-suspicious-container-activity.jpeg) |
| HTTP | HTTP method abuse (`http_method_abuse`): PUT, PATCH and DELETE on a read-only endpoint. No response action | [../user-guide.md](../user-guide.md#run-http_method_abuse-methods-an-endpoint-does-not-allow) | **Run on the local lab, and once against ShopCloud on AWS EC2**, both on 13 December 2026. In each: 9 of 9 requests refused with 405, 1 medium alert, risk 48. Cleanup was run for both | Local: [screenshots](#http-method-abuse-local-run-of-13-december-2026). EC2: [evidence folder](../evidence/http-method-abuse-ec2/README.md) |

Demonstrations 1 and 2 were driven by [`tools/run_local_demo.py`](../../tools/run_local_demo.py) through the platform's own API, as two different local test users (operator and approver). Demonstration 3 is recorded by the platform's own run reports, exported from the registered target's lab; [ec2-shopcloud.md section 6](ec2-shopcloud.md#6-what-these-reports-do-not-record) lists what those reports do not show. The tool's registered-target mode (`CAL_DEMO_LAB`, `SHOPCLOUD_URL`) can repeat it with pre-flight checks, a second verification and a check that nothing is left applied ([section 8](ec2-shopcloud.md#8-repeating-the-demonstration)).

TC3 was run by hand from the dashboard, as the same two local users. Its evidence is the platform's run report and a screenshot; [section 12 of its runbook](local-suspicious-container-activity.md#12-observed-results-12-december-2026) separates what each one shows.

Evidence files are JSON exports of what the API returned. They contain no cookies, tokens or passwords. Check every evidence file and runbook with [`tools/check_evidence.py`](../../tools/check_evidence.py) before committing it, and read it as well. For demonstration 3, see [ec2-shopcloud.md section 7](ec2-shopcloud.md#7-evidence-and-redaction-check).

## Screenshots for the submission

The screenshots under `docs/images/` from before December date from 19 November 2026. The ones numbered 1 to 15 below, in [`docs/images/demos/`](../images/demos/), were captured on 12 December 2026 from the dashboard (`http://127.0.0.1:5173`, logged in as `admin`). They show the runs, incidents and responses already recorded in the platform: **no scenario, response or approval was run to produce them**, and none was edited.

How they were captured: the browser pane inside the Claude desktop app, with the page rendered at a 1024-pixel-wide viewport (1280 for the target page), saved as PNG at the pane's resolution (800 × 819; the target page 590 × 530, a crop of its card). Each image was checked by eye for passwords, tokens, keys, account IDs, ARNs and public IP addresses. None appears. The only addresses shown are Docker-internal (`172.x`) and loopback (`127.0.0.1`), and the only user names are the lab accounts `admin`, `demo-operator` and `demo-approver`. The PNG files carry no embedded metadata.

### Priority 1

| # | Status | Screenshot | Page | What it shows |
|---|---|---|---|---|
| 1 | ☑ | [`d1-local-incident-risk.png`](../images/demos/d1-local-incident-risk.png) | `#/incidents/92e0a33c-b803-40a7-9d7e-4a061cb2b61d` | Demonstration 1 (local): the brute-force incident, open; summary cards (20 events, 1 alert, risk **60 / 100**, response reverted); the start of the attack timeline |
| 2 | ☑ | [`d1-local-incident-timeline.png`](../images/demos/d1-local-incident-timeline.png) | Same incident, attack timeline | Alert fired, incident opened (risk 60), response requested, **approved by demo-approver**, executed, verified (2 of 7 follow-up logins blocked with 429), reverted, cleanup; risk 60, **HIGH** |
| 3 | ☑ | [`d1-local-response-history.png`](../images/demos/d1-local-response-history.png) | Same incident, risk history and response panel | `temporary_rate_limit` **requested by demo-operator**; steps approved (demo-approver, approver), execute, verify, verify rollback; risk history 60 → 40 → 60 |
| 4 | ☑ | [`d2-local-incident-risk.png`](../images/demos/d2-local-incident-risk.png) | `#/incidents/74c5a981-e859-48c8-8975-3ac00c168b5c` | Demonstration 2 (local): the unauthorized-access incident; 8 events, 1 alert, risk **46 / 100**, response rolled back; timeline start |
| 5 | ☑ | [`d2-local-incident-timeline.png`](../images/demos/d2-local-incident-timeline.png) | Same incident, attack timeline | Alert (8 `authorization_denied` events for `lab_restricted` on `/api/orders`), incident opened (risk 46), `suspend_test_account` requested, **approved by demo-approver**, executed, verified, rollback requested, rolled back and verified, cleanup |
| 6 | ☑ | [`d2-local-response-history.png`](../images/demos/d2-local-response-history.png) | Same incident, risk history and response panel | `suspend_test_account` **requested by demo-operator**; approved (demo-approver), execute, verify, rollback, verify rollback; risk history 46 → 26 → 46 |
| 7 | ☑ | [`response-center-approvals.png`](../images/demos/response-center-approvals.png) | `#/responses`, filter **Reverted / rolled back** (table scrolled to the Approval column) | Demonstration 1 and 2 responses **"approved by demo-approver"**; the EC2 response (9 December) **"override by admin"** |
| 8 | ☑ | [`ec2-target-verified.png`](../images/demos/ec2-target-verified.png) | `#/targets`, the `shopcloud-ec2` card | **Authorized**, **Healthy**; registered, connection verified, telemetry verified; authorized for a controlled experiment (both scenarios, 0/3 runs used, 12 December); every capability supported. Captured through the tunnel to EC2, while the authorization was active |
| 9 | ☑ | [`d3-ec2-incident-risk.png`](../images/demos/d3-ec2-incident-risk.png) | `#/incidents/c62328f9-8ee0-4f67-9e64-7e9f1a83cc1f`, risk assessment | Demonstration 3 (EC2): risk **60 / 100, HIGH**, with "the asset criticality of target 'shopcloud-ec2'"; risk history; the end of the timeline (incident closed, rollback by admin) |
| 10 | ☑ | [`d3-ec2-response-history.png`](../images/demos/d3-ec2-response-history.png) | Same incident, response panel | `temporary_rate_limit` requested by admin; steps **overridden (admin, reason "ytv")**, execute, verify, rollback, verify rollback. This is the audited admin override, **not** approval by a second user |

### Priority 2

| # | Status | Screenshot | Page | What it shows |
|---|---|---|---|---|
| 11 | ☑ | [`dashboard-overview.png`](../images/demos/dashboard-overview.png) | `#/overview` | Environment health, 91 runs, 89 alerts, 19 open incidents of 89, experiment activity. The active lab selector shows `shopcloud-demo`, whose URL is `127.0.0.1:8090`: at capture time the local standalone ShopCloud was **stopped** and the tunnel to EC2 held that port, so the "ShopCloud healthy" tile was answered by the **EC2 ShopCloud** through the tunnel, not by the local standalone service |
| 12 | ☑ | [`incident-history.png`](../images/demos/incident-history.png) | `#/incidents` | The incident list, newest first: both EC2 incidents (9 December), then the demonstration 2 incident `74c5a981`, the first demonstration 2 attempt `2d61a35b` (the defective plan, recorded in `demo2-first-attempt-plan-defect-20261202.json`), and the demonstration 1 incident `92e0a33c` (2 December), with status and risk score |
| 13 | ☑ | [`d3-ec2-unauthorized-access-incident.png`](../images/demos/d3-ec2-unauthorized-access-incident.png) | `#/incidents/cbc4000d-681d-41da-8a66-f9f5be5725b0` | EC2 unauthorized access: risk **46 / 100**, open, response **"none requested"**; events received through the integration feed (`integration:shopcloud:…`) |
| 14 | ☑ | [`d1-local-run-report.png`](../images/demos/d1-local-run-report.png) | `#/runs/6052ae7f-0b57-4a9b-a251-9dd582545ce1` | The demonstration 1 run report: cleaned up, 21 s, lab `evaluation`, parameters. "Generated 12/12/2026" is when the page built the report, not when the run happened |
| 15 | ☑ | [`d3-ec2-incident-timeline.png`](../images/demos/d3-ec2-incident-timeline.png) | `#/incidents/c62328f9-8ee0-4f67-9e64-7e9f1a83cc1f`, top | Extra: the EC2 brute-force incident's summary and timeline, with events received through the integration feed (`integration:shopcloud:…`) |

### Priority 3: not captured (optional)

| # | Status | File | Page | Must be visible |
|---|---|---|---|---|
| 16 | ☐ | `d2-local-alert-evidence.png` | `#/alerts`, the demonstration 2 alert | The rule and its supporting events |
| 17 | ☐ | `d3-ec2-run-report.png` | `#/runs/4809316c-8e57-4e68-8356-0a9178f5a800` | The EC2 run completed, with the target `shopcloud-ec2` |

### TC3: captured from the live demonstration

| Status | Screenshot | Page | What it shows |
|---|---|---|---|
| ☑ | [`tc3-suspicious-container-activity.jpeg`](../images/demos/tc3-suspicious-container-activity.jpeg) | `#/incidents/f44711aa-bb23-4fbf-8e03-11361e28f29e` | 1 Docker event, 1 alert, risk **60 / 100, HIGH**; `stop_container` **requested by demo-operator**, **approved by demo-approver**, executed, verified, rolled back with the restored state verified; risk history 60 → 40 → 60 |

This one was supplied by the operator on 12 December 2026, after running the scenario, response and rollback, logged in as `demo-approver`. It is a 1600 × 758 JPEG, so the capture notes above do not apply to it. It contains no EXIF data. It was checked by eye for the same items; none appears.

### HTTP Method Abuse: local run of 13 December 2026

| Status | Screenshot | Page | What it shows |
|---|---|---|---|
| ☑ | [`http-method-abuse-incident-timeline.jpg`](../images/demos/http-method-abuse-incident-timeline.jpg) | `#/incidents/6284111f-b0b3-4f8c-8de9-e9498d55fb38` | Summary cards (9 events, 1 alert, risk **48 / 100**, response **"none requested"**) and the timeline, from scenario start to cleanup |
| ☑ | [`http-method-abuse-incident-events.jpg`](../images/demos/http-method-abuse-incident-events.jpg) | Same incident, **Supporting events** | The 9 `method_not_allowed` events behind the alert |
| ☑ | [`http-method-abuse-incident-risk.jpg`](../images/demos/http-method-abuse-incident-risk.jpg) | Same incident, risk assessment | Risk **48 / 100, MEDIUM**: 40 for severity, 8 for volume; no response requested |
| ☑ | [`http-method-abuse-run-report.jpg`](../images/demos/http-method-abuse-run-report.jpg) | `#/runs/838307df-fcdb-47ea-b049-20c3e2950422` | Run cleaned up, 8.5 s, lab `evaluation`; verification passed: PUT, PATCH and DELETE answered 405 and the products did not change |
| ☑ | [`http-method-abuse-run-detection.jpg`](../images/demos/http-method-abuse-run-detection.jpg) | Same run, script results and detection | 9 requests sent, 9 refused with 405; rule `http_method_abuse` (5 events in 60 s), 1 medium alert |
| ☑ | [`http-method-abuse-run-verification-cleanup.jpg`](../images/demos/http-method-abuse-run-verification-cleanup.jpg) | Same run, end of the report | Post-run check `methods_remain_refused` passed; cleanup done (`reset_target_state`) |

Run `838307df`, started from the dashboard by `admin` against the bundled local lab. The pages were captured after the run and its cleanup, without running the scenario again, at a 1024-pixel-wide viewport, and saved as 800 × 820 JPEG. Each image was checked by eye for the items above; none appears.

This scenario has **no response action**: ShopCloud's own 405 prevents the change, and CloudAttackLab detects the attempts and checks that the methods are still refused. The timeline's "No such endpoint" is ShopCloud's wording for a 405 as well as a 404; `/api/products` exists.

These six screenshots show the **local** run only.

### HTTP Method Abuse: AWS EC2 run of 13 December 2026

Run `303a2841`, started once from the dashboard against the registered target `shopcloud-ec2` (ShopCloud 1.2.0). It is a separate run from the local one above. The [evidence folder](../evidence/http-method-abuse-ec2/README.md) has the run report, the events matched to ShopCloud's own log on EC2, the alert and incident, the product comparison, the cleanup record and one screenshot.

| | Local run `838307df` | EC2 run `303a2841` |
|---|---|---|
| Target | Bundled Docker lab `evaluation` | `shopcloud-ec2 (external)`, through the tunnel |
| Telemetry | The container's log, read through Docker | ShopCloud's signed event feed |
| Requests refused with 405 | 9 of 9 | 9 of 9 |
| Alert and risk | 1 medium alert, risk 48 | 1 medium alert, risk 48 |
| Duration | 8.5 s | 20.5 s |

This is one successful run on EC2. It is not part of the November 2026 [evaluation](../evaluation-results.md).

Notes:

- **Approval flow.** Approval by a second user is shown by the **local** demonstrations only (screenshots 2, 3, 5, 6 and 7, 2 December: `demo-operator` requested, `demo-approver` approved) and by TC3 (12 December, the same two users). The EC2 response of 9 December was an audited admin override by one user (screenshots 7 and 10). No "pending approval" screenshot exists: it would need a new run and response. The approver's refused self-approval attempt is recorded in the demonstration 1 and 2 evidence files (`self_approval_attempt`).
- **Demonstration 4 has no screenshots.** It has not been run in AWS. Do not present any screenshot as demonstration 4 evidence.
- **Resolution.** The images are limited by the browser pane's size (800 pixels wide). For larger images, recapture them with the pane widened.
