# Risk model

How CloudAttackLab scores an incident's risk. This page covers the risk engine added in backend version 0.5 (Phase 2 of the [roadmap](architecture/PHASE0_AUDIT_AND_ROADMAP.md)). Code: `backend/app/risk/`.

The score is a rule of thumb for comparing incidents **inside this lab**. It does not predict financial loss and is not a universal measure of risk. There is no machine learning and no hidden weight: the score is exactly the sum of the factors written out in its explanation, limited to 0–100.

## The model file

The weights, caps and levels are in a versioned YAML file, reviewed like code:

- default: [`backend/app/risk/risk_model.yaml`](../backend/app/risk/risk_model.yaml), shipped with the backend;
- override: `RISK_MODEL_FILE`, the path of another model file. It must be a path the backend process can read; `docker-compose.yml` does not pass this setting or mount such a file, so with Docker it needs both added to the backend service. Outside Docker (tests, a local venv) it works as is.

The file is validated strictly when the backend starts. An unknown key, a missing factor or severity, levels out of order, or a number out of range stops the start-up with the file name and the reason (`docker compose logs backend`), instead of scoring with a broken model.

**Settings → Risk model** shows the active version, its levels and every weight. The same information is available from `GET /api/v1/risk/model`.

### Changing the model

1. Edit the file and **raise `version`**.
2. Rebuild and restart the backend: `docker compose up -d --build backend`. The file is built into the backend image, and the model is read once at start-up.
3. Reassess open incidents: **Settings → Risk model → Reassess open incidents** (admin), or `POST /api/v1/risk/reassess`.

Earlier assessments keep the version they were made with. Closed incidents are not reassessed.

## Factors (model version 2.0)

| Factor | Input | Points |
|---|---|---|
| Severity | The highest severity among the incident's alerts | info 10, low 25, medium 40, high 60, critical 80 |
| Volume | Events over the detection threshold, summed over the alerts | 2 each, at most 20. 0 when the threshold is not known |
| Correlated alerts | Alerts beyond the first | 5 each, at most 15 |
| Asset criticality | The registered target's criticality (set at registration). The bundled lab counts as `medium` | low −5, medium 0, high +10, critical +20 |
| Ongoing activity | The incident's events that arrived **after the incident was opened**, within the last 15 minutes before the assessment | +10 if there is at least one |
| Verified response | A response verified as working and still applied | −20. Once cleanup or a lab reset reverts it, 0, and the explanation says what reverted it |

Levels: **low** 0–24, **medium** 25–49, **high** 50–74, **critical** 75–100.

**Compatibility.** With these values every bundled-lab incident scores exactly what the 0.3 heuristic gave. Medium criticality adds 0, and run-scoped telemetry never adds evidence after an incident was opened. Tests check this over a grid of inputs (`test_risk_engine.py`), and every line of the old explanation is still in the new one, word for word.

**Ongoing activity today.** Telemetry is collected only during a run, and the incident is opened when the run ends. So this factor is 0 for every run-based incident until continuous collection arrives (roadmap Phase 4). It is implemented and tested, but it changes nothing yet.

## An explanation, line by line

```
Risk score: 60 out of 100.
Level: high.
+40: the highest alert severity is medium.
+20: 10 event(s) over the detection threshold of 10 (2 points each, at most 20).
+0: 0 additional correlated alert(s) (5 points each, at most 15).
+0: the asset criticality of the bundled lab is medium.
+0: no event arrived after the incident was opened within the last 15 minutes.
Risk model version 2.0.
This score is a simple rule of thumb for comparing incidents inside this lab. It does not predict financial loss and is not a universal measure of risk.
```

Each assessment also stores every factor as data: its key, points, input value and reason. `GET /incidents/{id}/risk` returns them.

## History and triggers

Every assessment is a row in `incident_risk_assessments`, with its time, trigger, actor, score, level, previous score, model version, factors and explanation. The incident keeps the latest values in `risk_score`, `risk_explanation` and `risk_level`, so every existing reader (the incident list, reports) works unchanged.

| Trigger | When | Actor |
|---|---|---|
| `new_alert` | An alert joins the incident (detection at the end of a run) | `system` |
| `response_verified` | A response is verified as working | the approver |
| `response_reverted` | Cleanup or a lab reset reverts a response | whoever ran it |
| `response_rolled_back` | An explicit rollback is verified ([response engine](response-engine.md#verification-rollback-cleanup)) | the approver who rolled it back |
| `manual` | An operator clicks **Reassess** on the incident | that operator |
| `model_changed` | An admin reassesses open incidents | that admin |
| `migrated` | The score an incident had before migration 0005 | `migration` |

An automatic trigger (`new_alert`, `response_verified`, `response_reverted`) that would store exactly the same result as the latest row adds no row. `manual` and `model_changed` always add one, so every request shows in the history. Manual reassessments are also in the audit log (`incident.risk_reassessed`), and so is reassessing all open incidents (`risk.reassessed_open`).

The incident page shows the history as a trend line and a table. Hover a row to read that assessment's full explanation.

### Migration 0005

Incidents scored before 0005 keep their score and explanation unchanged. Each gets one history row: trigger `migrated`, model version `legacy`, its factors read back from the stored explanation, and its level from the ranges above. Nothing is recomputed. The downgrade drops the history table and `risk_level`; scores stay.

## API

| Method and path | Role | What it does |
|---|---|---|
| `GET /risk/model` | viewer | The active model: version, source, levels, factors |
| `GET /risk/summary` | viewer | Open incidents per level, unscored ones, and how many open incidents with alerts were last assessed with another model version |
| `GET /incidents/{id}/risk` | viewer | The incident's current score, level and explanation, and its whole history, oldest first |
| `POST /incidents/{id}/risk/reassess` | operator | Assess again now (no body). `409 nothing_to_assess` for an incident without alerts |
| `POST /risk/reassess` | admin | Reassess every open incident with the current model (no body) |

Incident responses (`GET /incidents`, `GET /incidents/{id}`) also carry `risk_level`.

## Not in this model yet

These factors come with later phases, because the data they need does not exist yet:

- **Confidence** and **attack stage reached:** alerts gain a confidence and MITRE mapping, and incidents gain attack-chain stages, in Phase 4 (detection and correlation).
- **Business impact tags** on targets.
- **Mitigations in place** beyond a verified response, with the response engine in Phase 3.
- **Scores across labs over time** (a dashboard-wide trend): the history table holds the data; a chart over all incidents comes with the frontend work in Phase 8.
