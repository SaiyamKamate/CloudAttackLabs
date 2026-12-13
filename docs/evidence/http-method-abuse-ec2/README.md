# HTTP Method Abuse against ShopCloud on AWS EC2

Evidence of **one successful run** of `http_method_abuse` on 13 December 2026, against a ShopCloud 1.2.0 hosted on AWS EC2 and registered in CloudAttackLab as `shopcloud-ec2`. The run was started once and not repeated.

It is a single demonstration. It is **not** part of the [evaluation](../../evaluation-results.md) (45 of 45 runs), which covers only the original three scenarios.

## Result

| Check | Result | File |
|---|---|---|
| Run | `303a2841-8df3-410d-982b-4d3a5b9e21c1`, 13:03:29 to 13:03:50 UTC, completed, then cleaned up | [run-report.json](run-report.json) |
| Requests | 9 sent to `/api/products`: 3 PUT, 3 PATCH, 3 DELETE. All 9 answered 405 | [run-report.json](run-report.json), [ec2-shopcloud-log.jsonl](ec2-shopcloud-log.jsonl) |
| Telemetry | 9 `method_not_allowed` events received through the signed feed; each one is also in ShopCloud's log on EC2 | [events.json](events.json), [ec2-shopcloud-log.jsonl](ec2-shopcloud-log.jsonl) |
| Alert | 1, medium, 9 events: `7bbe9eca-7aa1-476b-8c79-f031df965e72` | [alert-and-incident.json](alert-and-incident.json) |
| Incident | 1, risk 48 (medium): `51037cec-f91d-4b27-bb59-8d9746d4eead` | [alert-and-incident.json](alert-and-incident.json) |
| Check after the run | `methods_remain_refused` passed: PUT, PATCH and DELETE each answered 405 | [run-report.json](run-report.json) |
| Products | Identical before the run, after it and after cleanup | [products-comparison.json](products-comparison.json) |
| Cleanup | `reset_target_state`, outcome `success`, at 13:04:52 UTC | [audit-and-cleanup.json](audit-and-cleanup.json) |
| Response action | None; the scenario has none | [run-report.json](run-report.json) |

Screenshot: [run-completed.jpg](run-completed.jpg), the run's page before cleanup. It shows local time (UTC+5:30).

**Detection is not real-time.** The rule was evaluated once, after the script had finished. The fifth refusal, which crossed the threshold, was at 13:03:37.476 UTC; the alert was raised 10.11 s later.

## The nine requests

The request ID links ShopCloud's own log line on EC2 to the event that CloudAttackLab stored. The times are UTC and are the same in both records.

| # | Time | Method | Status | Request ID (EC2 log) | Event ID (CloudAttackLab) |
|---|---|---|---|---|---|
| 1 | 13:03:31.333 | PUT | 405 | `a2274246-b39a-4d8f-b835-6c94142abe3a` | `6794e897-32de-44de-aca1-a15e126a9600` |
| 2 | 13:03:32.867 | PATCH | 405 | `cb497dc9-e17c-43c3-8622-685b4711b582` | `08da8fb4-7363-4bf5-bf9d-7f1bad35da79` |
| 3 | 13:03:34.407 | DELETE | 405 | `83341f27-9b5e-4273-b5f9-d6403387e4f4` | `fc3abb11-717b-49f0-814c-8577c5c3acd5` |
| 4 | 13:03:35.943 | PUT | 405 | `8d997949-f523-485f-95f8-9813a8160d1a` | `c5eace1b-2e11-4d5a-a458-2a977f7ed4c3` |
| 5 | 13:03:37.476 | PATCH | 405 | `1bf454af-8e98-4c44-8df2-faa9c360d181` | `01f32001-3e65-47b7-aa90-f1be3e4bb6b6` |
| 6 | 13:03:39.011 | DELETE | 405 | `4a22e237-e4cd-48e4-a18f-76a35aee9113` | `1b80714e-465f-4d10-97a1-573272f24775` |
| 7 | 13:03:40.574 | PUT | 405 | `309f43ba-73b0-4490-b849-9d7dbeafbfeb` | `8ca37ca1-0826-4cad-9818-a0994cd501a3` |
| 8 | 13:03:42.106 | PATCH | 405 | `9a7d255a-fee5-4975-8427-eb89cecd74db` | `a1dd28ef-aaa6-417f-8bc6-a8a785d7e9d6` |
| 9 | 13:03:43.648 | DELETE | 405 | `7927d172-b322-47e0-9bf0-9745abee7ffb` | `7628f42b-4fdb-4099-a5d6-62fa37324e67` |

All nine event IDs are listed in the alert's `event_ids`; the alert names the incident, and both name the run.

The log file has 16 lines: the 9 requests above, the 3 of the check after the run, and 4 `GET /api/products` made by the script and the check to compare the products. `events.json` has 11 events: the 9 requests and the script's two product reads. The check runs after collection has ended, so its requests are not stored as events.

## How it was recorded

- **Connection.** CloudAttackLab reached ShopCloud through an SSH tunnel ([guide](../../aws-ec2-shopcloud.md)), so the target address is `http://127.0.0.1:8090`. The signed handshake identified the application as `shopcloud-ec2`.
- **EC2 log.** Read over a separate SSH connection from ShopCloud's container log on the instance, while the run was in progress. Only lines for `/api/` paths were kept.
- **Events, alert, incident, audit records.** Exported read-only from CloudAttackLab's database. The run report was built by the platform's own report code.
- **Product lists.** Read from the target with one GET each, before the run, after it and after cleanup.

Observed at the time, but not provable from these files: the tunnel was open only for the test, the authorization allowed this one scenario for one run, and the clock of the CloudAttackLab machine was corrected by about 1 s before the run so that it agreed with the instance.

## What was left out

Every file here was read in full, and the screenshot was checked by eye. `tools/check_evidence.py` reports nothing in the text files. The originals contained no AWS account, instance or network IDs, public addresses, keys or tokens. Two things were still changed:

- The private Docker address that ShopCloud logs as the source of every request was replaced by `docker-gateway` in all files. It is the same single address throughout, so the rule's grouping by source is still visible.
- Three internal database identifiers were removed from the audit records: the row ID, the authorization ID and the target ID.

Everything else is as recorded.

`shopcloud-ec2` is the label configured in ShopCloud, not an AWS instance ID. `admin`, in the audit records, is the lab account that started the run and its cleanup.
