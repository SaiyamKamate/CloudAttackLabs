"""Lab Manager logic: database rows + the lab adapter + the target client.

There is one physical lab (lab/docker-compose.lab.yml, fixed ports), so only
one lab row may be starting or running at a time.
"""
from __future__ import annotations

import threading
import uuid
from contextlib import contextmanager
from typing import Any, Iterator, Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import audit
from ..errors import ApiError
from ..models import APPLIED_RESPONSE_STATUSES, Incident, Lab, LabStatus, ResponseAction, ResponseStatus, RunStatus, ScenarioRun
from ..response_manager.revert import baseline_checker, mark_reverted
from .adapter import ContainerStatus, LabAdapter, LabAdapterError
from .target import TargetClient, TargetError, TargetHealth
from .target_guard import TargetGuard, TargetUrlCheck

ACTIVE = (LabStatus.starting.value, LabStatus.running.value, LabStatus.degraded.value)
# labs.environment of a registered target's lab (targets/service.py). Its application
# runs outside CloudAttackLab: the Lab Manager never starts, stops or resets it.
EXTERNAL = "external"
# labs.environment of the AWS IAM lab (cloud_lab/constants.py). It has no containers:
# it is never started, stopped or reset through Docker, and never holds the Docker lab.
AWS = "aws"
NOT_DOCKER = (EXTERNAL, AWS)
# A scenario run that has not finished yet.
ACTIVE_RUN = (RunStatus.pending.value, RunStatus.running.value)


def active_run_in_lab(session: Session, lab_id: uuid.UUID) -> Optional[ScenarioRun]:
    """The lab's run that has not finished yet, if any (there is at most one)."""
    return session.scalars(
        select(ScenarioRun)
        .where(ScenarioRun.lab_id == lab_id, ScenarioRun.status.in_(ACTIVE_RUN))
        .order_by(ScenarioRun.started_at)
    ).first()


def refuse_while_run_active(session: Session, lab_id: uuid.UUID, what: str, why: str) -> None:
    """409 run_in_progress if a run is active in the lab. `what` is the refused operation."""
    run = active_run_in_lab(session, lab_id)
    if run is not None:
        raise ApiError(
            409,
            "run_in_progress",
            f"Run {run.id} ({run.scenario_id}) is {run.status} in this lab. {what} is refused until it "
            f"finishes, because {why}.",
        )

def _refuse_external(lab: Lab, what: str) -> None:
    if lab.environment == AWS:
        raise ApiError(
            409,
            "cloud_lab",
            f"Lab '{lab.name}' is the AWS IAM lab; it has no containers and cannot be {what} from here. "
            "Use the AWS IAM lab's authorizations and run cleanup.",
        )
    if lab.environment == EXTERNAL:
        raise ApiError(
            409,
            "external_lab",
            f"Lab '{lab.name}' belongs to a registered target that runs outside CloudAttackLab; "
            f"it cannot be {what} from here. Use Target Management.",
        )


# One start/stop/reset at a time (single backend process).
_operation_lock = threading.Lock()


@contextmanager
def _exclusive() -> Iterator[None]:
    if not _operation_lock.acquire(blocking=False):
        raise ApiError(409, "lab_busy", "Another lab operation is in progress; try again shortly.")
    try:
        yield
    finally:
        _operation_lock.release()


class LabManager:
    def __init__(
        self,
        session: Session,
        adapter: LabAdapter,
        target_clients: dict[str, TargetClient],
        *,
        guard: Optional[TargetGuard] = None,
        expected_services: tuple[str, ...] = (),
        container_services: tuple[str, ...] = (),
        actor: str = audit.ANONYMOUS_ACTOR,
        external_resolver=None,  # lab -> ResolvedTarget, for registered targets' labs
    ) -> None:
        self.session = session
        self.adapter = adapter
        self.target_clients = target_clients  # the configured lab targets
        self.guard = guard  # checks that the target URL points into the lab
        # The lab services that must be running for the lab to count as running
        # (the target, the test container, and Falco when it is enabled).
        self.expected_services = expected_services
        self.container_services = container_services  # the test container(s)
        self.status_detail: Optional[str] = None  # set by details()
        self.actor = actor
        self.external_resolver = external_resolver

    # --- create / read ----------------------------------------------------
    def create(self, name: str, target: str) -> Lab:
        if target not in self.target_clients:
            raise ApiError(
                422, "unknown_target", f"'{target}' is not a configured lab target {sorted(self.target_clients)}."
            )
        lab = Lab(name=name, target=target)
        self.session.add(lab)
        try:
            self.session.commit()
        except IntegrityError:
            self.session.rollback()
            raise ApiError(409, "lab_name_taken", f"A lab named '{name}' already exists.") from None
        return lab

    def list(self) -> list[Lab]:
        return list(self.session.scalars(select(Lab).order_by(Lab.created_at)))

    def get(self, lab_id: uuid.UUID) -> Lab:
        lab = self.session.get(Lab, lab_id)
        if lab is None:
            raise ApiError(404, "lab_not_found", f"No lab with id {lab_id}.")
        return lab

    def details(self, lab_id: uuid.UUID) -> tuple[Lab, list[ContainerStatus], TargetHealth]:
        lab = self.get(lab_id)
        if lab.environment == AWS:
            self.status_detail = "The AWS IAM lab: no containers. See /cloud-labs/aws-iam."
            return lab, [], TargetHealth(reachable=False, healthy=False, error="AWS IAM lab: no HTTP target")
        if lab.environment == EXTERNAL:
            self.status_detail = "Runs outside CloudAttackLab; verify and authorize it in Target Management."
            if self.external_resolver is None:
                return lab, [], TargetHealth(reachable=False, healthy=False, error="external target: see Target Management")
            return lab, [], self.external_resolver(lab).client.health()
        other = self._other_active_lab(lab)
        if other is not None:
            # The physical lab currently belongs to another lab row; do not report its containers as ours.
            self.status_detail = None
            return lab, [], TargetHealth(reachable=False, healthy=False, error=f"lab '{other.name}' is using the lab")
        try:
            containers = self.adapter.status()
        except LabAdapterError as exc:
            raise ApiError(502, "lab_runtime_error", str(exc)) from exc
        self.status_detail = self.reconcile(lab, containers)
        return lab, containers, self._client(lab).health()

    # --- stored status vs. the real containers -------------------------------
    def reconcile(self, lab: Lab, containers: list[ContainerStatus]) -> Optional[str]:
        """Compare a running (or degraded) lab's stored status with its real containers
        and correct it. Returns a sentence saying what is down, or None if all is well.

        - every expected container is down -> `stopped`
        - some are down                     -> `degraded`, naming them
        - all are up again                  -> `running`
        A test container stopped by an applied stop_container response is expected
        to be down (cleanup recreates it), so it does not make the lab degraded.
        """
        if lab.status not in (LabStatus.running.value, LabStatus.degraded.value) or not self.expected_services:
            return None
        by_service = {c.service: c for c in containers}
        stopped_on_purpose = self._stopped_by_response(lab)
        down: list[str] = []
        notes: list[str] = []
        for service in self.expected_services:
            container = by_service.get(service)
            state = container.state if container else "missing"
            if container is not None and container.state == "running" and container.health != "unhealthy":
                continue
            if service in stopped_on_purpose and container is not None:
                notes.append(f"{service} is {state}: stopped by an approved stop_container response; cleanup recreates it")
                continue
            down.append(f"{service} is {state}" + (" (unhealthy)" if container and container.health == "unhealthy" else ""))

        if down and len(down) == len(self.expected_services):
            new, detail = LabStatus.stopped, "Every lab container is down (" + ", ".join(down) + "). Start the lab again."
        elif down:
            new, detail = LabStatus.degraded, (
                "Lab degraded: " + ", ".join(down) + ". Runs are refused; Reset (or Start) the lab to bring it back."
            )
        else:
            new, detail = LabStatus.running, ("; ".join(notes) + ".") if notes else None

        if lab.status != new.value:
            previous = lab.status
            lab.status = new.value
            audit.record(
                self.session,
                actor=self.actor,
                action="lab.status_corrected",
                object_type="lab",
                object_id=str(lab.id),
                detail={
                    "lab_name": lab.name,
                    "status_before": previous,
                    "status_after": new.value,
                    "reason": detail or "every lab container is running again",
                },
            )
            self.session.commit()
        return detail

    def _stopped_by_response(self, lab: Lab) -> set[str]:
        """Container services that an applied stop_container response stopped."""
        applied = self.session.scalars(
            select(ResponseAction.id)
            .join(Incident, ResponseAction.incident_id == Incident.id)
            .where(
                Incident.lab_id == lab.id,
                ResponseAction.action == "stop_container",
                ResponseAction.status.in_(APPLIED_RESPONSE_STATUSES),
            )
        ).first()
        return set(self.container_services) if applied is not None else set()

    # --- start / stop / reset ---------------------------------------------
    def start(self, lab_id: uuid.UUID) -> Lab:
        lab = self.get(lab_id)
        _refuse_external(lab, "started")
        self._require_target_url(lab)
        with _exclusive():
            other = self._other_active_lab(lab)
            if other is not None:
                raise ApiError(409, "lab_conflict", f"Lab '{other.name}' is {other.status}; stop it first.")
            previous = lab.status
            lab.status = LabStatus.starting.value
            self.session.commit()
            try:
                self.adapter.start()
                self._client(lab).wait_healthy()
            except (LabAdapterError, TargetError) as exc:
                self._finish(lab, "lab.start", LabStatus.error, previous, error=str(exc))
                raise ApiError(502, "lab_start_failed", str(exc)) from exc
            self._finish(lab, "lab.start", LabStatus.running, previous)
        return lab

    def stop(self, lab_id: uuid.UUID) -> Lab:
        lab = self.get(lab_id)
        _refuse_external(lab, "stopped")
        with _exclusive():
            if lab.status in (LabStatus.created.value, LabStatus.stopped.value):
                raise ApiError(409, "lab_not_running", f"Lab '{lab.name}' is {lab.status}; there is nothing to stop.")
            previous = lab.status
            try:
                self.adapter.stop()
            except LabAdapterError as exc:
                self._finish(lab, "lab.stop", LabStatus.error, previous, error=str(exc))
                raise ApiError(502, "lab_stop_failed", str(exc)) from exc
            self._finish(lab, "lab.stop", LabStatus.stopped, previous)
        return lab

    def reset(self, lab_id: uuid.UUID) -> Lab:
        lab = self.get(lab_id)
        _refuse_external(lab, "reset")
        with _exclusive():
            # A degraded lab may be reset: that is how it is brought back.
            if lab.status not in (LabStatus.running.value, LabStatus.degraded.value):
                raise ApiError(409, "lab_not_running", f"Lab '{lab.name}' is {lab.status}; start it before a reset.")
            self._require_target_url(lab)
            refuse_while_run_active(
                self.session, lab.id, "Lab reset", "a reset recreates ShopCloud and would break that run"
            )
            previous = lab.status
            client = self._client(lab)
            try:
                # 1. fresh containers; 2. the target restores its own data, which may
                # live outside the container (the real ShopCloud can have a database).
                self.adapter.reset()
                client.wait_healthy()
                client.reset()
            except (LabAdapterError, TargetError) as exc:
                self._finish(lab, "lab.reset", LabStatus.error, previous, error=str(exc))
                raise ApiError(502, "lab_reset_failed", str(exc)) from exc
            # The baseline has the rate limit off, so an applied response is now reverted.
            mark_reverted(
                self.session, lab_id=lab.id, trigger="lab.reset", actor=self.actor,
                checker=baseline_checker(client, self.adapter, tuple(self.container_services)),
            )
            self._finish(lab, "lab.reset", LabStatus.running, previous)
        return lab

    # --- the target URL ---------------------------------------------------
    def target_url_check(self, lab: Lab) -> TargetUrlCheck:
        if lab.environment == AWS:
            return TargetUrlCheck(lab.target, "", False, "The AWS IAM lab has no target URL.")
        if lab.environment == EXTERNAL:
            if self.external_resolver is None:
                return TargetUrlCheck(lab.target, "", False, "External target: its URL is checked in Target Management.")
            return self.external_resolver(lab).url_check
        if self.guard is None:
            return TargetUrlCheck(lab.target, "", True)
        return self.guard.check(lab.target)

    def _require_target_url(self, lab: Lab) -> None:
        check = self.target_url_check(lab)
        if not check.allowed:
            raise ApiError(409, "target_url_refused", check.error)

    # --- internals --------------------------------------------------------
    def _client(self, lab: Lab) -> TargetClient:
        return self.target_clients[lab.target]

    def _other_active_lab(self, lab: Lab) -> Optional[Lab]:
        # Only the one physical (Docker) lab is shared; external targets run elsewhere.
        return self.session.scalars(
            select(Lab).where(Lab.id != lab.id, Lab.status.in_(ACTIVE), Lab.environment.notin_(NOT_DOCKER))
        ).first()

    def _finish(
        self, lab: Lab, action: str, status: LabStatus, previous: str, *, error: Optional[str] = None
    ) -> None:
        """Save the new status and the audit row in one commit."""
        lab.status = status.value
        detail: dict[str, Any] = {
            "lab_name": lab.name,
            "outcome": "failed" if error else "success",
            "status_before": previous,
            "status_after": status.value,
        }
        if error:
            detail["error"] = error
        audit.record(
            self.session, actor=self.actor, action=action, object_type="lab", object_id=str(lab.id), detail=detail
        )
        self.session.commit()
