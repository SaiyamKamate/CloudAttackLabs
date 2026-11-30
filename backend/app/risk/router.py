"""Risk endpoints: the model, a summary, an incident's risk history, reassessment."""
from __future__ import annotations

from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..auth.deps import require_admin, require_operator
from ..db import get_session
from ..errors import ApiError
from ..models import Incident, IncidentRiskAssessment, IncidentStatus, RiskTrigger, User
from .api_schemas import (
    AssessmentOut,
    IncidentRiskOut,
    ReassessedIncident,
    ReassessOpenOut,
    RiskModelOut,
    RiskSummaryOut,
)
from .model import DEFAULT_MODEL_FILE, RiskModel, get_risk_model
from .service import RiskEngine

router = APIRouter(tags=["risk"])


def get_model() -> RiskModel:
    return get_risk_model()


def _incident(session: Session, incident_id: UUID) -> Incident:
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise ApiError(404, "incident_not_found", f"No incident with id {incident_id}.")
    return incident


def _risk_out(engine: RiskEngine, incident: Incident) -> IncidentRiskOut:
    history = engine.history(incident)
    return IncidentRiskOut(
        incident_id=incident.id,
        score=incident.risk_score,
        level=incident.risk_level,
        explanation=incident.risk_explanation,
        model_version=history[-1].model_version if history else None,
        history=[AssessmentOut.model_validate(row) for row in history],
    )


@router.get("/risk/model", response_model=RiskModelOut)
def risk_model(model: RiskModel = Depends(get_model)):
    """The active risk model: version, levels and every factor's weights."""
    source = Path(model.source)
    shown = "built-in (backend/app/risk/risk_model.yaml)" if source == DEFAULT_MODEL_FILE else source.name
    return RiskModelOut(
        version=model.version,
        source=shown,
        levels=[{"name": level.name, "min_score": level.min_score} for level in model.levels],
        factors=model.factors.model_dump(),
    )


@router.get("/risk/summary", response_model=RiskSummaryOut)
def risk_summary(session: Session = Depends(get_session), model: RiskModel = Depends(get_model)):
    """Open incidents per risk level, and how many were assessed with an older model."""
    incidents = list(session.scalars(select(Incident).where(Incident.status == IncidentStatus.open.value)))
    by_level = {level.name: 0 for level in model.levels}
    unscored = older = 0
    for incident in incidents:
        if incident.risk_score is None:
            unscored += 1
            continue
        level = incident.risk_level or model.level_for(incident.risk_score)
        by_level[level] = by_level.get(level, 0) + 1
        if not incident.alerts:
            continue  # nothing to reassess it from, so it would never stop counting as "older"
        latest = session.scalars(
            select(IncidentRiskAssessment.model_version)
            .where(IncidentRiskAssessment.incident_id == incident.id)
            .order_by(IncidentRiskAssessment.assessed_at.desc(), IncidentRiskAssessment.id.desc())
        ).first()
        if latest != model.version:
            older += 1
    return RiskSummaryOut(
        model_version=model.version, open_incidents=len(incidents), by_level=by_level,
        unscored=unscored, assessed_with_older_model=older,
    )


@router.get("/incidents/{incident_id}/risk", response_model=IncidentRiskOut)
def incident_risk(incident_id: UUID, session: Session = Depends(get_session), model: RiskModel = Depends(get_model)):
    """The incident's current risk and every assessment, oldest first."""
    return _risk_out(RiskEngine(session, model), _incident(session, incident_id))


@router.post("/incidents/{incident_id}/risk/reassess", response_model=IncidentRiskOut)
def reassess_incident(
    incident_id: UUID,
    session: Session = Depends(get_session),
    model: RiskModel = Depends(get_model),
    user: User = Depends(require_operator),
):
    """Assess the incident again now (no body). Always adds a history row (trigger manual)."""
    incident = _incident(session, incident_id)
    if not incident.alerts:
        raise ApiError(409, "nothing_to_assess", "The incident has no alerts, so there is nothing to assess.")
    engine = RiskEngine(session, model)
    before = incident.risk_score
    result, _ = engine.reassess(incident, trigger=RiskTrigger.manual.value, actor=user.username)
    audit.record(
        session, actor=user.username, action="incident.risk_reassessed", object_type="incident",
        object_id=str(incident.id),
        detail={"score_before": before, "score": result.score, "level": result.level,
                "model_version": result.model_version},
    )
    session.commit()
    return _risk_out(engine, incident)


@router.post("/risk/reassess", response_model=ReassessOpenOut)
def reassess_open(
    session: Session = Depends(get_session),
    model: RiskModel = Depends(get_model),
    user: User = Depends(require_admin),
):
    """Reassess every open incident with the current model (no body; trigger model_changed)."""
    engine = RiskEngine(session, model)
    results = engine.reassess_open(actor=user.username)
    audit.record(
        session, actor=user.username, action="risk.reassessed_open", object_type="risk_model",
        object_id=model.version, detail={"model_version": model.version, "incidents": len(results)},
    )
    session.commit()
    return ReassessOpenOut(
        model_version=model.version,
        reassessed=[ReassessedIncident(id=i.id, score=r.score, level=r.level) for i, r in results],
    )
