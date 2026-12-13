# TC3: suspicious container activity on the bundled lab

**Status: executed with logged-in users on 12 December 2026**, up to and including the verified rollback. Scenario cleanup was **not run**. Falco was disabled, so detection used Docker telemetry only. Section 12 records the results and which source each one comes from; sections 1 to 11 are the procedure, for repeating the run.

Evidence: [run report (JSON)](evidence/report-suspicious-container-activity-642b5893-f13a-4d69-8bfa-5d9e5736af64.json) and [incident screenshot](../images/demos/tc3-suspicious-container-activity.jpeg).

Earlier evidence:
- The 17 November 2026 evaluation: 15/15 detections and 15/15 verified `stop_container` responses ([evaluation results](../evaluation-results.md)).
- Dashboard screenshots from 19 November 2026 (`docs/images/17-*` to `20-*`).

All of those runs are from **before logins existed**: every one of their 22 `stop_container` responses (21 reverted, 1 rejected) is recorded as decided by `anonymous`. This demonstration is the first TC3 run with approval by a second, logged-in user.

## 1. Objective

Show the full loop on the bundled lab's test container:
- an intruder-style shell is started inside a running container (`docker exec`);
- CloudAttackLab detects it from Docker runtime events with `suspicious_container_process`, opens an incident and scores it;
- an operator requests the recommended `stop_container`, and a **different** user approves it;
- the platform stops the container, verifies it is stopped, rolls the response back (starts the container again) and verifies that, recording every step in the audit log.

This is the only scenario whose telemetry is container runtime events rather than application logs, and the only one whose response acts on a workload rather than on the application.

## 2. Architecture and prerequisites

```
demo-operator ─┐                         ┌─► test_container (bundled lab, alpine:3.20, no network)
demo-approver ─┼─► backend API :8000 ────┤      docker exec  sh -c "id; : cloudattacklab-scenario-marker"
dashboard :5173┘   scenario engine       │      Docker event exec_start  (Falco alert, optional)
                   detection → incident → risk → recommendation → approval (second user)
                   → execute (docker stop) → verify (container_not_running)
                   → rollback (docker start) → verify rollback (container_running) → audit
```

| Item | Where | Requirement |
|---|---|---|
| Scenario | [`scenarios/suspicious_container_activity.yaml`](../../scenarios/suspicious_container_activity.yaml) | `suspicious_container_activity` 1.0.0, type `container`, target `test_container` |
| Script | [`scenarios/scripts/suspicious_container_activity.py`](../../scenarios/scripts/suspicious_container_activity.py) | Calls `run_marker()` only |
| Fixed command | [`backend/app/lab_manager/container.py`](../../backend/app/lab_manager/container.py) | `sh -c "id; : cloudattacklab-scenario-marker"`; no parameter can change it |
| Detection rule | [`rules/suspicious_container_process.yaml`](../../rules/suspicious_container_process.yaml) | Event `suspicious_process`, resource `test_container`, severity high, threshold 1 in 60 s, grouped by resource |
| Response | `stop_container`, [`backend/app/response/catalog.py`](../../backend/app/response/catalog.py) | Disruptive and reversible: approval required, separation of duties applies |
| Lab | Bundled Docker lab `evaluation` ([`lab/docker-compose.lab.yml`](../../lab/docker-compose.lab.yml)) | **Running.** The scenario is refused on external targets (`shopcloud-demo`, `shopcloud-ec2`) |
| Users | `demo-operator` (operator), `demo-approver` (approver) | Two different logins. Do **not** use the admin override |
| Falco | `FALCO_ENABLED` | Optional. Off by default: the alert then holds the Docker event only |

**Isolation.** The test container runs `sleep infinity` with `network_mode: none`, a read-only file system, 32 MB of memory and 0.1 CPU. The platform execs into, stops or starts a container only if it carries the label `cloudattacklab.role=test-target` **and** belongs to the lab's own Compose project (`check_test_container`). ShopCloud, Falco and every platform container fail that check. The command prints the user ID and exits; it changes nothing.

## 3. Before the run (about 5 minutes)

- [ ] 3.1 Platform up: the dashboard (`http://127.0.0.1:5173`) answers and shows "Backend connected".
- [ ] 3.2 **Labs & Environments** → `evaluation` → **Start**. Wait until the lab is running, its ShopCloud (`127.0.0.1:8081`) is healthy and the test container is running (it has no health check). This does not touch `shopcloud-demo` on port 8090.
- [ ] 3.3 In the top bar, set the active lab to `evaluation`.
- [ ] 3.4 Optional, Falco: only if `FALCO_ENABLED=true` was set in `.env` and the backend recreated beforehand. Not needed for this demonstration.
- [ ] 3.5 Know the two passwords (`demo-operator`, `demo-approver`). Only a person types them.

## 4. Execution steps

| Step | As | Dashboard action | Expected |
|---|---|---|---|
| 4.1 | `demo-operator` | **Attack Scenarios** → *Suspicious Container Activity* → **Run scenario** → confirm | The run starts. It is refused with nothing changed if the lab or test container is not running |
| 4.2 | `demo-operator` | Wait for the run (a few seconds) | Run `completed`. The script summary shows the fixed command and exit code 0 |
| 4.3 | `demo-operator` | Open the run's incident (**Incidents**, newest) | One incident, alert `suspicious_container_process` (high) |
| 4.4 | `demo-operator` | In the incident's **Response** panel: **Request scenario response** (`stop_container`) | Status `pending_approval`. The preview says "docker stop (5-second grace period)" |
| 4.5 | — | Log out (user menu), log in as `demo-approver` | — |
| 4.6 | `demo-approver` | Open the same incident (or **Response Center** → *Pending approval*) → **Approve**, with a reason, e.g. "TC3: stop the compromised test container" | Approved, executed (`docker stop`), then **verified**: `container_not_running` passed |
| 4.7 | `demo-approver` | **Rollback** on the response, with a reason | Rolled back (`docker start`), rollback verified: `container_running` |
| 4.8 | `demo-operator` or `demo-approver` | Run's **Cleanup** (recreates the test container) | Run `cleaned_up` |

Do not let `demo-operator` approve its own request, and do not use the admin account for the approval: the point of TC3 is approval by a second user. A request not approved within 30 minutes expires.

## 5. Expected telemetry

| Source | Event | Required |
|---|---|---|
| Docker events | `exec_start` on `test_container`, normalized to `suspicious_process`, reference `docker:test_container:exec_start-<ns>` | Yes (minimum 1) |
| Falco | Alert from the lab rule ([`lab/falco/cloudattacklab_rules.yaml`](../../lab/falco/cloudattacklab_rules.yaml)), `suspicious_process` with source `falco` | Only with `FALCO_ENABLED=true`; it joins the same alert |

Events are tied to the run by its run ID and the container ID (event correlation key `run:<run_id>|container:<id>`). The incident groups by resource: `run:<run_id>|resource:test_container`.

## 6. Detection and incident

- One alert, `suspicious_container_process`, "Suspicious process in the test container", severity high.
- One incident for the run. Detection runs when the run ends.

## 7. Risk assessment

Expected from the evaluation: **60 / 100** with Docker events only (**62** with Falco, one event over the threshold). The risk factors and history are on the incident. After a verified response the score drops while it is applied, and returns when it is rolled back, as in D1 and D2. Record the values actually shown.

## 8. Response and approval

- Recommended by the scenario's own `response` (rule `scenario_response`).
- `stop_container` is disruptive, so separation of duties applies: the requester cannot approve. An admin **could** approve their own request as an audited override. This demonstration must not use it.
- The platform refuses the action unless the container is the lab's test container and is running.

## 9. Verification and rollback

| Phase | Check | Detail |
|---|---|---|
| Verify | `container_not_running` | Up to 3 attempts, 1 s apart. Passed means `verified` |
| Rollback | `docker start` of the same container | Refused if the container was not recorded as running before the action |
| Verify rollback | `container_running` | `docker inspect` shows it running |
| Cleanup | `recreate_test_container` | A fresh test container; any `stop_container` still in effect is marked `reverted` |

If verification is `failed` or `inconclusive`, leave the response as it is, note the detail shown, and use the run's cleanup to return to the baseline.

## 10. Evidence

| File | What it is |
|---|---|
| [`report-suspicious-container-activity-642b5893-f13a-4d69-8bfa-5d9e5736af64.json`](evidence/report-suspicious-container-activity-642b5893-f13a-4d69-8bfa-5d9e5736af64.json) | The platform's own run report, generated 12 December 2026, 16:30:21 UTC, after the rollback |
| [`tc3-suspicious-container-activity.jpeg`](../images/demos/tc3-suspicious-container-activity.jpeg) | The incident page after the rollback, logged in as `demo-approver`: summary cards, full attack timeline, risk assessment and history, start of the response panel. Times are local (UTC+5:30) |

Check both documents and evidence before committing:

```bash
python tools/check_evidence.py docs/demos/evidence/report-suspicious-container-activity-*.json docs/demos/local-suspicious-container-activity.md docs/demos/README.md
```

`tools/run_local_demo.py` supports only `lab`, `d1` and `d2`, so TC3 is run from the dashboard and its report is exported from the run page.

## 11. Afterwards (restore)

- [ ] 11.1 The response is rolled back (or reverted by cleanup) and the run is `cleaned_up`.
- [ ] 11.2 Optional: **Labs & Environments** → `evaluation` → **Stop**.
- [ ] 11.3 Set the active lab back to `shopcloud-demo (external)`.
- [ ] 11.4 Log out of the demonstration accounts.

## 12. Observed results (12 December 2026)

| Item | Value |
|---|---|
| Run | `642b5893-f13a-4d69-8bfa-5d9e5736af64`, lab `evaluation` |
| Incident | `f44711aa-bb23-4fbf-8e03-11361e28f29e`, still open |
| Response | `7afeac22-7189-4a9f-b0a6-5201e3ac2de2`, `stop_container` on container `0443a3ae39c4` |

### 12.1 Recorded in the run report (JSON)

| Result | Value |
|---|---|
| Run | `completed`, 15:14:17.284 → 15:14:20.182 UTC (2.898 s), no error |
| Script | Fixed marker command in `test_container`, exit code 0 |
| Telemetry | **1 event**, source `docker`, type `suspicious_process`; expected minimum 1, met |
| Detection | 1 alert, `suspicious_container_process`, severity high, threshold 1 in 60 s |
| Detection latency | **2.476 s**, from the Docker event (15:14:17.660) to the alert (15:14:20.136) |
| Risk | **60 / 100, high**: +60 for the alert severity, nothing else added |
| Response | `stop_container`, requested 16:07:03.056, approved by `demo-approver` 16:18:01.358, executed 16:18:01.633, verified 16:18:01.668 |
| Response verification | `container_not_running`: **passed** (`docker inspect` returned `running: false`) |
| Final response status | `rolled_back`; the risk explanation names `demo-approver` |
| Post-run verification | `null`: the report holds **no** post-run check |
| Cleanup | `not_run` |

The report does **not** contain who requested the response, when it was rolled back, or the result of the rollback check.

### 12.2 Recovery, shown separately by the screenshot

![TC3 incident page after the rollback](../images/demos/tc3-suspicious-container-activity.jpeg)

- The response was requested by `demo-operator` and approved by `demo-approver`.
- "Rollback of stop_container requested by demo-approver", 21:49:32 local time (16:19:32 UTC).
- "Response stop_container rolled back by demo-approver; **the restored state was verified**", 21:49:33 (16:19:33 UTC).
- Risk history 60 → 40 → 60: 40 (medium) while the container was stopped, back to 60 after the rollback.

The screenshot shows the platform's statement that the restored state was verified. It does not show the lab page or a container status list.

### 12.3 Checked afterwards, not in either evidence file

These were read from the platform's database and from Docker on 12 December 2026, without changing anything:

- The audit log has `demo-operator` starting the run and requesting the response, and `demo-approver` approving it. The decision is `approved`, not an admin override.
- The rollback check `container_running` passed (`running: true`).
- The lab `evaluation` and its test container were running after the demonstration. It is the **same** container (`0443a3ae39c4`), stopped at 16:18:01 and started again at 16:19:32 UTC by the rollback.

### 12.4 Limits of this run

- **Docker telemetry detected the process.** `FALCO_ENABLED` was false and Falco was not running, so there is no Falco alert and this run says nothing about Falco detection.
- **Cleanup was not run.** The container was restored by the rollback, not recreated by cleanup. Step 4.8 and item 11.1 remain open for this run.
- The recorded approval and rollback reasons are placeholder text ("asads" and "test"), not real justifications.
- The response was requested about 53 minutes after detection and approved 11 minutes later. These are manual pauses, not platform response times.
- This is one run. The detection and response rates come from the [evaluation](../evaluation-results.md), not from this demonstration.

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| Run refused: scenario not supported | The active lab is an external target | Set the active lab to `evaluation` |
| Run refused: prerequisite `container_running` | Lab stopped, or the test container is stopped from an earlier run | Start the lab, or run the earlier run's cleanup (or **Reset** the lab) |
| `stop_container` refused: `container_not_running` | The container is already stopped | Run cleanup, then start a new run |
| Approval refused: `403 Forbidden` ("This needs the 'approver' role") | The user is an operator and lacks the approver role | Log in as `demo-approver` and approve |
| Approval refused: `separation_of_duties` | The approver is also the requester | Have a different approver decide, or request as `demo-operator` and approve as `demo-approver` |
| Another run is active | One run per lab at a time | Wait for it to finish or clean it up |
| No Falco event in the alert | `FALCO_ENABLED=false` | Expected; the Docker event is enough |
