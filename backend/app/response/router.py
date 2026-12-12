"""Response engine endpoints (Phase 3): list, recommendations, plans, re-verify, rollback, policy.

No body can choose an action, its parameters or its target: plans are built from
recommendations (by id), recommendations from the incident, the scenario and the
policy file. Bodies carry only ids, an order, and reasons.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth.deps import get_current_user, require_approver, require_operator
from ..config import Settings, get_settings
from ..db import get_session
from ..lab_manager.adapter import LabAdapter
from ..lab_manager.router import get_adapter, get_target_clients
from ..lab_manager.target import TargetClient
from ..models import ResponsePlan, User
from ..response_manager.api_schemas import ResponseOut
from ..scenario_engine.engine import ScenarioEngine
from ..scenario_engine.router import get_aws_clients, get_aws_sleep, get_scenario_engine
from ..targets.resolve import get_client_factory
from ..targets.service import ClientFactory
from .catalog import CATALOG
from .engine import ResponseEngine
from .policy import DEFAULT_POLICY_FILE, ResponsePolicy, get_response_policy
from .recommend import Recommender

router = APIRouter(tags=["response engine"])


def get_policy() -> ResponsePolicy:
    return get_response_policy()


def get_engine(
    session: Session = Depends(get_session),
    scenarios: ScenarioEngine = Depends(get_scenario_engine),
    target_clients: dict[str, TargetClient] = Depends(get_target_clients),
    adapter: LabAdapter = Depends(get_adapter),
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory = Depends(get_client_factory),
    policy: ResponsePolicy = Depends(get_policy),
    user: User = Depends(get_current_user),
    aws_clients=Depends(get_aws_clients),
    aws_sleep=Depends(get_aws_sleep),
) -> ResponseEngine:
    # aws_clients is only called for the AWS IAM lab, and only once the live-operation switches are on.
    return ResponseEngine(
        session, scenarios, target_clients, lab_adapter=adapter, container_targets=settings.container_targets,
        settings=settings, client_factory=client_factory, user=user, policy=policy, aws_clients=aws_clients,
        aws_sleep=aws_sleep,
    )


# --- bodies and answers ---------------------------------------------------------------
class Reason(BaseModel):
    model_config = ConfigDict(extra="ignore")  # only the reason is read
    reason: Optional[str] = Field(default=None, max_length=500)


class PlanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recommendation_ids: list[UUID] = Field(min_length=1, max_length=10)  # in the order to run


class RecommendationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID
    action: str
    parameters: dict[str, Any]
    priority: int
    rule_id: str
    reason: str
    evidence: dict[str, Any]
    benefit: str
    side_effects: str
    reversible: bool
    requires_approval: bool
    blocked_reason: Optional[str]
    policy_version: str
    created_at: datetime


class PlanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID
    status: str
    created_by: str
    created_at: datetime
    updated_at: datetime
    policy_version: Optional[str]
    risk_score_at_creation: Optional[int]
    risk_level_at_creation: Optional[str]
    cancelled_by: Optional[str]
    cancel_reason: Optional[str]
    actions: list[ResponseOut]


class PolicyOut(BaseModel):
    version: str
    source: str
    approval: dict[str, Any]
    limits: dict[str, Any]
    recommendations: list[dict[str, Any]]
    actions: list[dict[str, Any]]


# --- endpoints ------------------------------------------------------------------------------
@router.get("/responses", response_model=list[ResponseOut])
def list_responses(
    status: Optional[str] = None,
    incident_id: Optional[UUID] = None,
    plan_id: Optional[UUID] = None,
    limit: int = Query(default=200, ge=1, le=1000),
    engine: ResponseEngine = Depends(get_engine),
):
    """Response actions, newest first."""
    return engine.list(status=status, incident_id=incident_id, plan_id=plan_id, limit=limit)


@router.get("/incidents/{incident_id}/recommendations", response_model=list[RecommendationOut])
def latest_recommendations(incident_id: UUID, engine: ResponseEngine = Depends(get_engine)):
    """The most recent recommendations for the incident (empty until generated)."""
    return Recommender(engine).latest(incident_id)


@router.post("/incidents/{incident_id}/recommendations", response_model=list[RecommendationOut],
             dependencies=[Depends(require_operator)])
def generate_recommendations(incident_id: UUID, engine: ResponseEngine = Depends(get_engine)):
    """Work out the recommendations now (no body). Never executes anything."""
    return Recommender(engine).generate(incident_id)


@router.get("/incidents/{incident_id}/plans", response_model=list[PlanOut])
def incident_plans(incident_id: UUID, session: Session = Depends(get_session)):
    return list(session.scalars(
        select(ResponsePlan).where(ResponsePlan.incident_id == incident_id).order_by(ResponsePlan.created_at)))


@router.post("/incidents/{incident_id}/plans", response_model=PlanOut, status_code=201,
             dependencies=[Depends(require_operator)])
def create_plan(incident_id: UUID, body: PlanCreate, engine: ResponseEngine = Depends(get_engine)):
    """A draft plan from recommendations, in the given order. Nothing is changed yet."""
    return engine.create_plan(incident_id, body.recommendation_ids)


@router.get("/plans/{plan_id}", response_model=PlanOut)
def get_plan(plan_id: UUID, engine: ResponseEngine = Depends(get_engine)):
    return engine.get_plan(plan_id)


@router.post("/plans/{plan_id}/submit", response_model=PlanOut, dependencies=[Depends(require_operator)])
def submit_plan(plan_id: UUID, engine: ResponseEngine = Depends(get_engine)):
    """Preview every action and ask for approval (no body)."""
    return engine.submit_plan(plan_id)


@router.post("/plans/{plan_id}/approve", response_model=PlanOut, dependencies=[Depends(require_approver)])
def approve_plan(plan_id: UUID, body: Optional[Reason] = None, engine: ResponseEngine = Depends(get_engine)):
    """Approve and run every waiting action in order."""
    return engine.approve_plan(plan_id, reason=body.reason if body else None)


@router.post("/plans/{plan_id}/reject", response_model=PlanOut, dependencies=[Depends(require_approver)])
def reject_plan(plan_id: UUID, body: Reason, engine: ResponseEngine = Depends(get_engine)):
    return engine.reject_plan(plan_id, reason=body.reason)


@router.post("/plans/{plan_id}/cancel", response_model=PlanOut, dependencies=[Depends(require_operator)])
def cancel_plan(plan_id: UUID, body: Optional[Reason] = None, engine: ResponseEngine = Depends(get_engine)):
    """Cancel what has not run yet (the plan's creator, or an approver)."""
    return engine.cancel_plan(plan_id, reason=body.reason if body else None)


@router.post("/responses/{response_id}/reverify", response_model=ResponseOut,
             dependencies=[Depends(require_operator)])
def reverify_response(response_id: UUID, engine: ResponseEngine = Depends(get_engine)):
    """Run the verification again (an inconclusive or verified action)."""
    return engine.verify_again(response_id)


@router.post("/responses/{response_id}/rollback", response_model=ResponseOut, dependencies=[Depends(require_approver)])
def rollback_response(response_id: UUID, body: Reason, engine: ResponseEngine = Depends(get_engine)):
    """Undo an applied action and verify the restored state (reason required)."""
    return engine.rollback(response_id, reason=body.reason)


@router.get("/response/policy", response_model=PolicyOut)
def response_policy(policy: ResponsePolicy = Depends(get_policy)):
    source = Path(policy.source)
    shown = "built-in (backend/app/response/response_policies.yaml)" if source == DEFAULT_POLICY_FILE else source.name
    return PolicyOut(
        version=policy.version, source=shown, approval=policy.approval.model_dump(),
        limits=policy.limits.model_dump(), recommendations=[r.model_dump() for r in policy.recommendations],
        actions=[{"action": s.action, "title": s.title, "adapter": s.adapter, "disruptive": s.disruptive,
                  "reversible": s.reversible, "verification": s.verification.check,
                  "effective_approval": policy.approval_for(s.disruptive).model_dump()}
                 for s in CATALOG.values()],
    )
