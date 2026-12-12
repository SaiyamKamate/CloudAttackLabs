"""Response Manager: the original request / approve / reject API, now on the response engine.

Since Phase 3 the work is done by app/response/ (plans, previews, approval
policies, guarded execution, verification, rollback). This class keeps the
original interface for the existing endpoints and callers:

- `request(incident_id)`: the scenario's own response, as a one-action plan,
  previewed and waiting for approval. Nothing is changed on the target.
- `approve(response_id)`: approve, execute and verify, synchronously.
- `reject(response_id)`: reject; nothing is changed.

Every safety rule of the original manager still holds (action and parameters
from the scenario, never the request; the lab's configured target or a
registered target with an active authorization and capability; the container
from the incident's own evidence, label-checked right before `docker stop`;
never left `approved`). See app/response/engine.py.
"""
from __future__ import annotations

import uuid
from typing import Optional

from sqlalchemy.orm import Session

from .. import audit
from ..lab_manager.adapter import LabAdapter
from ..lab_manager.target import TargetClient
from ..models import ResponseAction, ResponseStatus, User
from ..response.catalog import CATALOG
from ..response.engine import LEGACY_OPEN, ResponseEngine
from ..scenario_engine.engine import ScenarioEngine

SUPPORTED_ACTIONS = tuple(CATALOG)
OPEN = LEGACY_OPEN
__all__ = ["OPEN", "SUPPORTED_ACTIONS", "ResponseManager", "ResponseStatus"]


class ResponseManager:
    def __init__(
        self,
        session: Session,
        engine: ScenarioEngine,
        target_clients: dict[str, TargetClient],
        *,
        adapter: Optional[LabAdapter] = None,
        container_targets: Optional[dict[str, str]] = None,
        actor: str = audit.ANONYMOUS_ACTOR,
        settings=None,
        client_factory=None,
        user: Optional[User] = None,
        aws_clients=None,
        aws_sleep=None,
    ) -> None:
        self.response_engine = ResponseEngine(
            session, engine, target_clients, lab_adapter=adapter, container_targets=container_targets,
            settings=settings, client_factory=client_factory, user=user, actor=actor, aws_clients=aws_clients,
            aws_sleep=aws_sleep,
        )
        if user is None:
            # Callers without a user (scripts, older tests) act with the approver role they were checked for.
            self.response_engine.role = "admin"

    def get(self, response_id: uuid.UUID) -> ResponseAction:
        return self.response_engine.get(response_id)

    def request(self, incident_id: uuid.UUID) -> ResponseAction:
        return self.response_engine.request_from_scenario(incident_id)

    def approve(self, response_id: uuid.UUID, *, reason: Optional[str] = None, wait: bool = True) -> ResponseAction:
        return self.response_engine.approve(response_id, reason=reason, wait=wait)

    def reject(self, response_id: uuid.UUID, *, reason: Optional[str] = None) -> ResponseAction:
        return self.response_engine.reject(response_id, reason=reason)
