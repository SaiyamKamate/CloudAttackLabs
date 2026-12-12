"""The risk engine's database side: build an incident's snapshot, assess it,
store the result on the incident and append it to the incident's history.

Triggers (models.RiskTrigger): new_alert, response_verified, response_reverted
(called by the detection and response code), manual (an operator) and
model_changed (an admin, after changing the model). An automatic trigger that
would store exactly the same result as the latest row adds no row; a manual or
model_changed one always does, so every request is visible in the history.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    AuditLog,
    Incident,
    IncidentRiskAssessment,
    IncidentStatus,
    Lab,
    ResponseAction,
    ResponseStatus,
    RiskTrigger,
    ScenarioRun,
    Target,
)
from .assess import Assessment, Snapshot, assess
from .model import RiskModel, get_risk_model

SYSTEM_ACTOR = "system"
EXTERNAL = "external"  # labs.environment of a registered target's lab
AUTOMATIC = {
    RiskTrigger.new_alert.value,
    RiskTrigger.response_verified.value,
    RiskTrigger.response_reverted.value,
    RiskTrigger.response_rolled_back.value,
    RiskTrigger.response_reverified.value,
}
AWS_LAB_ENVIRONMENT = "aws"  # app/cloud_lab/constants.py LAB_ENVIRONMENT (not imported: no AWS code here)
UNDONE = (ResponseStatus.reverted.value, ResponseStatus.rolled_back.value)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite returns naive datetimes; every stored time is UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RiskEngine:
    def __init__(
        self,
        session: Session,
        model: Optional[RiskModel] = None,
        *,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        self.session = session
        self.model = model or get_risk_model()
        self.clock = clock

    # --- snapshot ----------------------------------------------------------------------
    def snapshot(self, incident: Incident, threshold: Optional[int] = None, *, now: Optional[datetime] = None) -> Snapshot:
        now = now or self.clock()
        alerts = sorted(incident.alerts, key=lambda alert: str(alert.id))
        if threshold is None:
            threshold = scenario_threshold(self.session, incident)
        criticality, source = self._criticality(incident)

        opened = _aware(incident.created_at)
        since = now - timedelta(minutes=self.model.factors.ongoing_activity.window_minutes)
        seen: set = set()
        after_open = 0
        for alert in alerts:
            for event in alert.events:
                if event.event_id in seen:
                    continue
                seen.add(event.event_id)
                at = _aware(event.timestamp)
                if opened is not None and at is not None and at > opened and at >= since:
                    after_open += 1

        worked = [
            response
            for response in sorted(incident.responses, key=lambda r: _aware(r.requested_at) or now)
            if response.verified_at is not None and (response.verification_result or {}).get("passed") is True
        ]
        applied = next((r.action for r in worked if r.status == ResponseStatus.verified.value), None)
        # Only a verified response still in effect lowers the score; one undone by cleanup, a lab
        # reset or a verified rollback is named with 0 points. Failed, inconclusive or a rollback
        # that could not be confirmed never lower it (they are not `verified`).
        reverted = next((r for r in reversed(worked) if r.status in UNDONE), None)
        return Snapshot(
            severities=tuple(alert.severity for alert in alerts),
            event_counts=tuple(alert.event_count for alert in alerts),
            threshold=threshold,
            criticality=criticality,
            criticality_source=source,
            events_after_open=after_open,
            verified_response=applied,
            reverted_response=(reverted.action, reverted_by(self.session, reverted)) if reverted and not applied else None,
        )

    def _criticality(self, incident: Incident) -> tuple[str, str]:
        default = self.model.factors.asset_criticality.bundled_lab
        lab = self.session.get(Lab, incident.lab_id) if incident.lab_id else None
        if lab is not None and lab.environment == EXTERNAL:
            target = self.session.scalars(select(Target).where(Target.lab_id == lab.id)).first()
            if target is not None:
                return (target.criticality or "medium"), f"target '{target.name}'"
        if lab is not None and lab.environment == AWS_LAB_ENVIRONMENT:
            # The same weight as the bundled lab: a sandbox role inside a permissions boundary.
            return default, "the AWS IAM lab's sandbox role"
        return default, "the bundled lab"

    # --- assess and store ------------------------------------------------------------------
    def reassess(
        self,
        incident: Incident,
        *,
        trigger: str,
        actor: str = SYSTEM_ACTOR,
        threshold: Optional[int] = None,
    ) -> tuple[Assessment, Optional[IncidentRiskAssessment]]:
        """Assess, store the result on the incident and append a history row. The caller commits."""
        now = self.clock()
        result = assess(self.snapshot(incident, threshold, now=now), self.model)
        previous = self.latest(incident)
        incident.risk_score = result.score
        incident.risk_explanation = result.explanation
        incident.risk_level = result.level

        factors = [factor.as_dict() for factor in result.factors]
        unchanged = (
            previous is not None
            and previous.score == result.score
            and previous.level == result.level
            and previous.model_version == result.model_version
            and [f.get("points") for f in previous.factors or []] == [f["points"] for f in factors]
            and [f.get("reason") for f in previous.factors or []] == [f["reason"] for f in factors]
        )
        if unchanged and trigger in AUTOMATIC:
            return result, None
        row = IncidentRiskAssessment(
            incident_id=incident.id,
            assessed_at=now,
            trigger=trigger,
            actor=actor,
            score=result.score,
            level=result.level,
            previous_score=previous.score if previous is not None else None,
            model_version=result.model_version,
            factors=factors,
            explanation=result.explanation,
        )
        self.session.add(row)
        self.session.flush()
        return result, row

    def latest(self, incident: Incident) -> Optional[IncidentRiskAssessment]:
        self.session.flush()
        return self.session.scalars(
            select(IncidentRiskAssessment)
            .where(IncidentRiskAssessment.incident_id == incident.id)
            .order_by(IncidentRiskAssessment.assessed_at.desc(), IncidentRiskAssessment.id.desc())
        ).first()

    def history(self, incident: Incident) -> list[IncidentRiskAssessment]:
        return list(self.session.scalars(
            select(IncidentRiskAssessment)
            .where(IncidentRiskAssessment.incident_id == incident.id)
            .order_by(IncidentRiskAssessment.assessed_at, IncidentRiskAssessment.id)
        ))

    def reassess_open(self, *, actor: str) -> list[tuple[Incident, Assessment]]:
        """Reassess every open incident that has alerts with the current model (trigger model_changed)."""
        incidents = [i for i in self.session.scalars(
            select(Incident).where(Incident.status == IncidentStatus.open.value).order_by(Incident.created_at)
        ) if i.alerts]
        return [(i, self.reassess(i, trigger=RiskTrigger.model_changed.value, actor=actor)[0]) for i in incidents]


def reverted_by(session: Session, response: ResponseAction) -> str:
    """What reverted a response, from its response.reverted audit row (e.g. "cleanup:manual", "lab.reset"),
    or "rollback by <user>" for an explicit, verified rollback."""
    if response.status == ResponseStatus.rolled_back.value:
        row = session.scalars(
            select(AuditLog)
            .where(AuditLog.object_type == "response_action", AuditLog.object_id == str(response.id),
                   AuditLog.action == "response.rolled_back")
            .order_by(AuditLog.id.desc())
        ).first()
        return f"rollback by {row.actor}" if row is not None else "rollback"
    row = session.scalars(
        select(AuditLog)
        .where(
            AuditLog.object_type == "response_action",
            AuditLog.object_id == str(response.id),
            AuditLog.action == "response.reverted",
        )
        .order_by(AuditLog.id.desc())
    ).first()
    trigger = (row.detail or {}).get("trigger") if row is not None else None
    return trigger or "cleanup"


def scenario_threshold(session: Session, incident: Incident) -> Optional[int]:
    """The detection threshold the incident's alerts were raised with, if it can be read.

    The scenario's own threshold; for an observation run, the threshold its
    first alert's rule was checked with.
    """
    run = session.get(ScenarioRun, incident.run_id) if incident.run_id else None
    if run is None:
        return None
    from ..detection.checks import threshold_for
    from ..errors import ApiError
    from ..scenario_engine.router import get_scenario_engine  # late: avoids an import cycle

    try:
        scenario = get_scenario_engine().get(run.scenario_id)
    except ApiError:
        return None

    first = min(incident.alerts, key=lambda alert: str(alert.id), default=None)
    return threshold_for(scenario, run.parameters, first.rule_id if first is not None else None)
