"""The "Scenarios and runs" endpoints from docs/api-contract.md."""
from __future__ import annotations

from functools import lru_cache
from typing import Callable
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..db import get_session
from ..detection.engine import DetectionEngine
from ..lab_manager.adapter import LabAdapter
from ..lab_manager.router import get_adapter, get_target_clients
from ..lab_manager.target import TargetClient
from ..schemas.scenario import ScenarioDefinition
from .api_schemas import RunCreate, RunOut, ScenarioSummary
from .engine import ScenarioEngine
from .service import ScenarioService
from ..targets.resolve import get_client_factory
from ..targets.service import ClientFactory
from ..auth.deps import get_current_user, require_operator
from ..cloud_lab.aws import AwsClients, default_aws_clients
from ..models import User

router = APIRouter(tags=["scenarios"])


@lru_cache
def get_scenario_engine() -> ScenarioEngine:
    settings = get_settings()
    return ScenarioEngine(
        settings.scenarios_dir,
        set(settings.lab_targets) | set(settings.container_targets),
        set(settings.container_targets),
        {"aws_iam"} if settings.aws_lab.enabled else set(),
    )


@lru_cache
def get_detection_engine() -> DetectionEngine:
    return DetectionEngine(get_settings().rules_dir)


def get_aws_clients(settings: Settings = Depends(get_settings)) -> Callable[[], AwsClients]:
    """Builds the AWS IAM lab's clients only when a cloud run or its cleanup needs them."""
    return lambda: default_aws_clients(settings.aws_lab)


def get_aws_sleep() -> Callable[[float], None]:
    """The wait between probe retries (tests make it instant)."""
    import time

    return time.sleep


def get_service(
    session: Session = Depends(get_session),
    engine: ScenarioEngine = Depends(get_scenario_engine),
    target_clients: dict[str, TargetClient] = Depends(get_target_clients),
    settings: Settings = Depends(get_settings),
    adapter: LabAdapter = Depends(get_adapter),
    detection: DetectionEngine = Depends(get_detection_engine),
    client_factory: ClientFactory = Depends(get_client_factory),
    user: User = Depends(get_current_user),
    aws_clients: Callable[[], AwsClients] = Depends(get_aws_clients),
    aws_sleep: Callable[[float], None] = Depends(get_aws_sleep),
) -> ScenarioService:
    return ScenarioService(
        session, engine, target_clients, settings, adapter, detection,
        client_factory=client_factory, actor=user.username, aws_clients=aws_clients,
        aws_sleep=aws_sleep,
    )


@router.get("/scenarios", response_model=list[ScenarioSummary])
def list_scenarios(service: ScenarioService = Depends(get_service)):
    return [ScenarioSummary.from_definition(s) for s in service.list_scenarios()]


@router.get("/scenarios/{scenario_id}", response_model=ScenarioDefinition)
def get_scenario(scenario_id: str, service: ScenarioService = Depends(get_service)):
    return service.get_scenario(scenario_id)


@router.post("/labs/{lab_id}/runs", response_model=RunOut, status_code=201, dependencies=[Depends(require_operator)])
def start_run(lab_id: UUID, body: RunCreate, service: ScenarioService = Depends(get_service)):
    return service.start_run(lab_id, body.scenario_id, authorization_id=body.authorization_id,
                             confirm_scope_fingerprint=body.confirm_scope_fingerprint)


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(run_id: UUID, service: ScenarioService = Depends(get_service)):
    return service.get_run(run_id)


@router.post("/runs/{run_id}/cleanup", response_model=RunOut, dependencies=[Depends(require_operator)])
def cleanup_run(run_id: UUID, service: ScenarioService = Depends(get_service)):
    return service.cleanup_run(run_id)
