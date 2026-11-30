"""Recommendations: which response actions fit an incident, why, and whether they can run.

Deterministic and explained; never executes anything. Inputs: the incident's
alerts (rule, severity, evidence), its latest risk score and level (Phase 2),
whether the activity is ongoing, the scenario and its own `response` section,
the target and its capabilities, and every earlier response on the incident.

Candidates, highest priority first:
1. the scenario's own response (priority 100), as before Phase 3;
2. every policy rule (response_policies.yaml) whose rule ids and minimum risk
   level match.
The same action proposed twice is merged (the reasons are combined).
"""
from __future__ import annotations

from typing import Any, Optional

from sqlalchemy import select

from ..models import (
    APPLIED_RESPONSE_STATUSES,
    Incident,
    IncidentRiskAssessment,
    ResponseAction,
    ResponseRecommendation,
    ResponseStatus,
)
from .catalog import CATALOG, get_spec
from .engine import SCENARIO_SOURCE, ResponseEngine
from .errors import ResponseRefused
from .policy import RISK_LEVELS

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def _level_at_least(level: Optional[str], minimum: str) -> bool:
    if level not in RISK_LEVELS:
        return minimum == "low"
    return RISK_LEVELS.index(level) >= RISK_LEVELS.index(minimum)


class Recommender:
    def __init__(self, engine: ResponseEngine) -> None:
        self.engine = engine
        self.session = engine.session
        self.policy = engine.policy

    def generate(self, incident_id) -> list[ResponseRecommendation]:
        incident = self.engine._open_incident(incident_id)
        scenario = self.engine._scenario_for(incident)
        rule_ids = sorted({alert.rule_id for alert in incident.alerts})
        severities = [a.severity for a in incident.alerts if a.severity in SEVERITY_ORDER]
        highest = max(severities, key=SEVERITY_ORDER.index) if severities else None
        ongoing = self._ongoing(incident)
        evidence = self._evidence(incident, rule_ids)
        context = (f"risk {incident.risk_score} ({incident.risk_level or 'not scored'}), highest severity "
                   f"{highest or 'unknown'}{', activity ongoing' if ongoing else ''}")

        candidates: dict[str, dict[str, Any]] = {}
        if scenario.response is not None:
            action = scenario.response.action.value if hasattr(scenario.response.action, "value") \
                else str(scenario.response.action)
            if action in CATALOG:
                raw = {} if action == "stop_container" else dict(scenario.response.parameters)
                candidates[action] = {"rule_id": SCENARIO_SOURCE, "priority": 100, "raw": raw,
                                      "reasons": [f"The scenario '{scenario.id}' defines this response."]}
        for rule in self.policy.recommendations:
            if not set(rule.rule_ids) & set(rule_ids):
                continue
            if not _level_at_least(incident.risk_level, rule.min_risk_level):
                continue
            entry = candidates.get(rule.action)
            if entry is None:
                candidates[rule.action] = {"rule_id": rule.id, "priority": rule.priority,
                                           "raw": dict(rule.parameters), "reasons": [rule.reason]}
            else:
                entry["reasons"].append(rule.reason)

        previous = list(self.session.scalars(
            select(ResponseAction).where(ResponseAction.incident_id == incident.id)
            .order_by(ResponseAction.requested_at)))
        rows: list[ResponseRecommendation] = []
        now = self.engine.clock()  # one timestamp marks one set of recommendations
        for action, entry in sorted(candidates.items(), key=lambda kv: -kv[1]["priority"]):
            spec = get_spec(action)
            blocked: Optional[str] = None
            parameters: dict[str, Any] = {}
            try:
                parameters = self.engine._action_parameters(spec, entry["raw"], scenario, incident)
                ctx = self.engine._context(incident, scenario, spec, execution=True)
                from .adapters import get_adapter
                get_adapter(spec.adapter).validate(spec, parameters, ctx)
            except ResponseRefused as exc:
                blocked = exc.detail
            history = [r for r in previous if r.action == action]
            in_effect = next((r for r in history if r.status in APPLIED_RESPONSE_STATUSES), None)
            waiting = next((r for r in history if r.status in (ResponseStatus.proposed.value,
                                                                 ResponseStatus.pending_approval.value)), None)
            if in_effect is not None and blocked is None:
                blocked = f"already in effect (response {in_effect.id} is {in_effect.status})"
            elif waiting is not None and blocked is None:
                blocked = f"already requested (response {waiting.id} is {waiting.status})"
            earlier = [f"{r.status} on {r.requested_at:%Y-%m-%d %H:%M}" for r in history
                       if r.status in (ResponseStatus.failed.value, ResponseStatus.inconclusive.value,
                                       ResponseStatus.rollback_failed.value)]
            reason = " ".join(entry["reasons"]) + f" Context: {context}."
            if earlier:
                reason += f" Earlier attempts of this action: {', '.join(earlier)}."
            row = ResponseRecommendation(
                incident_id=incident.id, action=action, parameters=parameters, priority=entry["priority"],
                rule_id=entry["rule_id"], reason=reason, evidence=evidence, benefit=spec.benefit,
                side_effects=spec.side_effects, reversible=spec.reversible, requires_approval=True,
                blocked_reason=blocked, policy_version=self.policy.version, created_at=now,
            )
            self.session.add(row)
            rows.append(row)
        self.session.flush()
        from .. import audit
        audit.record(self.session, actor=self.engine.actor, action="response.recommended", object_type="incident",
                     object_id=str(incident.id),
                     detail={"policy_version": self.policy.version,
                             "recommendations": [{"action": r.action, "rule_id": r.rule_id,
                                                  "blocked": r.blocked_reason} for r in rows]})
        self.session.commit()
        return rows

    def latest(self, incident_id) -> list[ResponseRecommendation]:
        """The most recent set of recommendations for the incident (one generate() call)."""
        rows = list(self.session.scalars(
            select(ResponseRecommendation).where(ResponseRecommendation.incident_id == incident_id)
            .order_by(ResponseRecommendation.created_at.desc())))
        if not rows:
            return []
        newest = rows[0].created_at
        same = [r for r in rows if r.created_at == newest]
        return sorted(same, key=lambda r: -r.priority)

    def _ongoing(self, incident: Incident) -> bool:
        latest = self.session.scalars(
            select(IncidentRiskAssessment).where(IncidentRiskAssessment.incident_id == incident.id)
            .order_by(IncidentRiskAssessment.assessed_at.desc())).first()
        if latest is None:
            return False
        return any(f.get("key") == "ongoing_activity" and (f.get("points") or 0) > 0 for f in latest.factors or [])

    @staticmethod
    def _evidence(incident: Incident, rule_ids: list[str]) -> dict[str, Any]:
        events = {e.event_id: e for alert in incident.alerts for e in alert.events}
        return {
            "alert_ids": [str(a.id) for a in incident.alerts],
            "rule_ids": rule_ids,
            "event_count": len(events),
            "source_ips": sorted({e.source_ip for e in events.values() if e.source_ip}),
            "usernames": sorted({e.username for e in events.values() if e.username}),
            "containers": sorted({e.container_id for e in events.values() if e.container_id}),
            "confidence": "not available (alerts gain a confidence in Phase 4)",
        }
