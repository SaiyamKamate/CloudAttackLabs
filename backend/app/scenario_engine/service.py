"""Scenario run orchestration: pre-flight, background execution, cleanup, audit.

One active run per lab. Runs happen on a background thread; the API returns the
run id straight away. Cleanup also runs automatically if a run fails or times out.

An observation run (scenario type `observation`) runs no script and sends
nothing to the lab. For its duration it collects the same telemetry an attack
run would (the target's logs, the test container's Docker events and, with
FALCO_ENABLED, Falco's alerts) through the same ingest code, then checks it
against every detection rule. It measures what traffic sent from outside the
platform (normal use) would raise.
"""
from __future__ import annotations

import dataclasses
import logging
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Optional

from sqlalchemy import or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, object_session

from .. import audit
from ..config import Settings
from ..detection.checks import OBSERVATION, PARAMETER as CHECKS_PARAMETER, as_parameter, observation_checks
from ..detection.engine import DetectionEngine
from ..errors import ApiError
from ..lab_manager.adapter import LabAdapter, LabAdapterError
from ..models import Event, Lab, LabStatus, RunStatus, ScenarioRun
from ..response_manager.revert import baseline_checker, mark_reverted
from ..schemas.scenario import ScenarioDefinition
from ..lab_manager.target import TargetClient, TargetError
from ..lab_manager.target_guard import TargetGuard
from ..lab_manager.service import refuse_while_run_active
from ..config import FALCO_SERVICE
from ..lab_manager.container import TargetRefused
from ..telemetry.container import DockerEventSource, make_docker_event_normalizer, make_falco_normalizer
from ..telemetry.factory import make_service_source, make_source
from ..telemetry.ingest import IngestResult, TelemetryIngestor, ingest_until_settled
from ..telemetry.normalize import RunContext
from ..telemetry.source import TelemetrySource, TelemetrySourceError
from . import runner
from .engine import ScenarioEngine
from .preflight import run_preflight
from .verification import run_verification
from ..targets.resolve import ResolvedTarget, is_external, require_authorization, resolve_lab_target
from ..targets.service import ClientFactory, TargetService, default_client_factory
from ..connectors.capabilities import find as find_capability
from ..telemetry.integration import IntegrationFeedSource
from ..cloud_lab import constants as cloud_constants
from ..cloud_lab import experiment as cloud_experiment
from ..cloud_lab import ownership as cloud_ownership
from ..cloud_lab import recovery as cloud_recovery
from ..cloud_lab.authorization import CloudLabService, aware as cloud_aware
from ..cloud_lab.aws import AwsAccessError, AwsClients
from ..models import AuthorizationStatus, CloudExperimentAuthorization, ResponseStatus
from ..telemetry.cloudtrail import CloudTrailSource, normalize_cloudtrail

log = logging.getLogger("cloudattacklab.scenarios")

TERMINAL = (
    RunStatus.completed.value,
    RunStatus.incomplete.value,
    RunStatus.failed.value,
    RunStatus.cleaned_up.value,
)
ACTIVE_RUN = (RunStatus.pending.value, RunStatus.running.value)
def cleanup_failure_text(state: dict[str, Any], run_id: Any) -> str:
    """A partial AWS IAM lab cleanup, in words: where it stopped, and what that left."""
    quarantine = {True: "AWSDenyAll is still attached (the role stays quarantined)",
                  False: "AWSDenyAll is not attached",
                  None: "whether AWSDenyAll is attached is unknown"}[state.get("quarantined")]
    baseline = {True: "cal-d4-baseline is intact", False: "cal-d4-baseline is NOT as expected",
                None: "the baseline was not read"}[state.get("baseline_ok")]
    stage = state.get("stage")
    if stage == "uncertain":
        head = "UNCERTAIN STATE, manual intervention required: "
    elif stage == "requarantined":
        head = "role re-quarantined after a failed verification, manual investigation required: "
    else:
        head = ""
    next_step = ("Do not retry until a person has checked the role; see docs/aws-iam-lab.md section 5b."
                 if state.get("requires_manual") else
                 f"Retry with POST /api/v1/runs/{run_id}/cleanup; see docs/aws-iam-lab.md section 5b.")
    return f"{head}stopped at '{stage}': {state.get('error')} ({quarantine}; {baseline}). {next_step}"


# After the collector's time is up and it was told to stop: how long it may take to
# finish the call it is in (every source call is bounded by its own timeouts).
COLLECTOR_STOP_SECONDS = 60

# One active run per lab, across the single backend process.
_active_labs: set[uuid.UUID] = set()
_active_lock = threading.Lock()


@dataclass
class Feed:
    """One telemetry source collected during a run, and how its records are normalized."""

    source: TelemetrySource
    what: str                                   # for messages, e.g. "shopcloud log lines"
    normalizer: Optional[Callable[..., Any]] = None  # None: ShopCloud's mapping
    required: bool = True     # a settling source that returns nothing at all fails the run
    settle: bool = False      # after the run, poll until the record count stops growing
    hint: str = (             # added to the error when a required source returned nothing
        "Check that the monitoring stack's Alloy is running and shipping the lab container's logs."
    )
    container_id: Optional[str] = None  # the container this feed is about, if not the run's own
    # Poll while the script runs (else only after it). Off for CloudTrail: its events
    # arrive minutes late and LookupEvents allows 2 requests per second.
    poll_during_run: bool = True
    # This feed's own settle timing after the run; None: the global (Loki) one.
    settle_interval_seconds: Optional[float] = None
    settle_timeout_seconds: Optional[float] = None
    # How much before the run's start a record may be stamped (a source with coarser times).
    start_tolerance_seconds: float = 0.0


@dataclass(frozen=True)
class CloudRun:
    """What a cloud run's background work needs: the AWS clients and the authorized account."""

    clients: AwsClients
    account: str
    attempts: int
    authorization_id: uuid.UUID


class CollectionCancelled(Exception):
    """The run stopped waiting for telemetry (the collector's time is up)."""


class ScenarioService:
    def __init__(
        self,
        session: Session,
        engine: ScenarioEngine,
        target_clients: dict[str, TargetClient],
        settings: Settings,
        adapter: LabAdapter,
        detection: DetectionEngine,
        *,
        actor: str = audit.ANONYMOUS_ACTOR,
        client_factory: ClientFactory = default_client_factory,
        aws_clients: Optional[Callable[[], AwsClients]] = None,
        aws_sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.session = session
        self.engine = engine
        self.target_clients = target_clients
        self.settings = settings
        self.adapter = adapter
        self.detection = detection
        self.actor = actor
        self.client_factory = client_factory  # registered targets' integration API
        # The AWS IAM lab's clients, built only when a cloud run or its cleanup needs them.
        self.aws_clients = aws_clients
        self.aws_sleep = aws_sleep  # between probe retries (tests make it instant)
        # Checks, before every run, that the target URL points into the lab.
        self.guard = TargetGuard(settings.lab_targets, settings.lab_compose_file, adapter)
        # Background threads open their own session on the same database.
        self._bind: Engine = session.get_bind()

    # --- reads ------------------------------------------------------------
    def list_scenarios(self) -> list[ScenarioDefinition]:
        return self.engine.list()

    def get_scenario(self, scenario_id: str) -> ScenarioDefinition:
        return self.engine.get(scenario_id)

    def get_run(self, run_id: uuid.UUID) -> ScenarioRun:
        run = self.session.get(ScenarioRun, run_id)
        if run is None:
            raise ApiError(404, "run_not_found", f"No run with id {run_id}.")
        return run

    # --- start a run ------------------------------------------------------
    def start_run(
        self, lab_id: uuid.UUID, scenario_id: str, *,
        authorization_id: Optional[uuid.UUID] = None, confirm_scope_fingerprint: Optional[str] = None,
    ) -> ScenarioRun:
        lab = self.session.get(Lab, lab_id)
        if lab is None:
            raise ApiError(404, "lab_not_found", f"No lab with id {lab_id}.")
        scenario = self.engine.get(scenario_id)  # 404 if not a valid scenario

        if scenario.type == "cloud" or lab.environment == cloud_constants.LAB_ENVIRONMENT:
            if scenario.type != "cloud" or lab.environment != cloud_constants.LAB_ENVIRONMENT:
                raise ApiError(409, "scenario_not_supported",
                               "Cloud scenarios run only in the AWS IAM lab, and the AWS IAM lab runs only them.")
            return self._start_cloud_run(lab, scenario, authorization_id, confirm_scope_fingerprint)
        if authorization_id is not None or confirm_scope_fingerprint is not None:
            raise ApiError(422, "not_a_cloud_run",
                           "authorization_id and confirm_scope_fingerprint are only for AWS IAM lab runs.")

        # Refuse (409) if the lab is not running or the target is not one of the lab's targets.
        is_container = scenario.type == "container"
        is_observation = scenario.type == OBSERVATION
        external = is_external(lab)
        resolved: Optional[ResolvedTarget] = None
        authorization = None
        if external and scenario.type != "application":
            raise ApiError(
                409, "scenario_not_supported",
                f"Only application scenarios can run against a registered target; '{scenario.id}' is {scenario.type}.",
            )
        if is_container:
            # Every Docker lab has the configured container targets (the test container).
            if scenario.target not in self.settings.container_targets:
                raise ApiError(409, "unknown_target", f"'{scenario.target}' is not a configured container target.")
        elif external:
            resolved = self._resolve(lab)
            target_row = resolved.target
            if scenario.target != target_row.kind:
                raise ApiError(
                    409, "target_mismatch",
                    f"scenario targets '{scenario.target}' but '{target_row.name}' is a '{target_row.kind}' target.",
                )
            # Nothing is sent unless the pinned URL still passes the URL policy.
            if not resolved.url_check.allowed:
                raise ApiError(409, "target_url_refused", resolved.url_check.error)
            # Prove, now, that the same application still answers with the key.
            targets = TargetService(
                self.session, self.settings, client_factory=self.client_factory, actor=self.actor,
                scenarios=self.engine.list(),
            )
            targets.verify(target_row.id)
            if target_row.telemetry_verified_at is None:
                raise ApiError(409, "not_verified", f"Verify the telemetry integration of '{target_row.name}' first.")
            # The target must still offer everything the scenario needs (from the handshake just made).
            capability = find_capability(targets.capabilities(target_row), f"scenario:{scenario.id}")
            if capability is None or not capability.supported:
                raise ApiError(
                    409, "capability_missing",
                    f"'{target_row.name}' cannot run '{scenario.id}': "
                    f"{capability.reason if capability else 'no connector supports it'}.",
                )
            # Registration is not permission: an explicit, active authorization must name this scenario.
            authorization = require_authorization(target_row, scenario.id)
        else:
            if scenario.target != lab.target:
                raise ApiError(
                    409,
                    "target_mismatch",
                    f"scenario targets '{scenario.target}' but lab '{lab.name}' targets '{lab.target}'.",
                )
            if lab.target not in self.target_clients:
                raise ApiError(409, "unknown_target", f"'{lab.target}' is not a configured lab target.")
            # Nothing is sent unless the configured URL is inside the lab (SHOPCLOUD_URL).
            url_check = self.guard.check(lab.target)
            if not url_check.allowed:
                raise ApiError(409, "target_url_refused", url_check.error)
            if not is_observation:
                resolved = self._resolve(lab)
        if lab.status != LabStatus.running.value:
            raise ApiError(409, "lab_not_running", f"Lab '{lab.name}' is {lab.status}; start it before a run.")

        target = resolved.client if resolved is not None else (None if is_container else self.target_clients[lab.target])
        base_url = resolved.base_url if resolved is not None else (None if is_container else self.settings.lab_targets[lab.target])
        # Confirm the script exists before accepting the run (an observation has none).
        script_path = (
            None
            if is_observation
            else runner.resolve_script(self.settings.scenario_scripts_dir, scenario.execution.script)
        )
        parameters = dict(scenario.execution.parameters)
        if is_observation:
            # Fix, now, which rules the run is checked against and with what threshold.
            parameters[CHECKS_PARAMETER] = as_parameter(
                observation_checks(self.detection.rules(), self.engine.list())
            )

        self._acquire(lab_id)  # one active run per lab (409 if busy)
        try:
            run_preflight(  # 409 on failure
                scenario,
                target,
                self.settings.lab_test_accounts,
                adapter=self.adapter,
                container_targets=self.settings.container_targets,
            )
            if is_container and self.settings.falco_enabled:
                self._check_falco_running()

            run = ScenarioRun(
                lab_id=lab.id,
                scenario_id=scenario.id,
                scenario_version=scenario.version,
                status=RunStatus.pending.value,
                parameters=parameters,
            )
            self.session.add(run)
            self.session.flush()
            detail = {"scenario_id": scenario.id, "lab_id": str(lab.id), "parameters": dict(run.parameters)}
            if authorization is not None:
                # Spend one run of the authorization in the same commit as the run.
                authorization.runs_used += 1
                detail.update(
                    authorization_id=str(authorization.id),
                    authorization_runs_used=authorization.runs_used,
                    authorization_max_runs=authorization.max_runs,
                    target_id=str(resolved.target.id),
                    target_name=resolved.target.name,
                    base_url=resolved.base_url,
                    resolved_ip=resolved.target.resolved_ip,
                    instance_id=resolved.target.instance_id,
                )
            audit.record(
                self.session,
                actor=self.actor,
                action="run.start",
                object_type="scenario_run",
                object_id=str(run.id),
                detail=detail,
            )
            self.session.commit()
            run_id = run.id
        except BaseException:
            self._release(lab_id)
            raise

        thread = threading.Thread(
            target=self._run_in_background,
            args=(run_id, lab_id, scenario, base_url, str(script_path) if script_path else None, scenario.target, resolved),
            name=f"run-{run_id}",
            daemon=True,
        )
        thread.start()
        return run

    # --- the AWS IAM lab ---------------------------------------------------
    def _clients(self) -> AwsClients:
        if self.aws_clients is None:
            raise ApiError(409, "aws_unavailable", "No AWS access is configured for the AWS IAM lab.")
        try:
            return self.aws_clients()
        except AwsAccessError as exc:
            raise ApiError(409, "aws_unavailable", str(exc)) from None

    def _start_cloud_run(
        self, lab: Lab, scenario: ScenarioDefinition, authorization_id: Optional[uuid.UUID],
        confirm_scope_fingerprint: Optional[str],
    ) -> ScenarioRun:
        """Every check happens before the run exists and before AWS is changed:
        the switches; the lab and target; the authorization (exact scope fingerprint, an
        operator other than its granter, scenario, attempts, time left, runs left) against
        the account and region STS reports as the monitor role; then the read-only
        pre-flight (policies and probes). The run and one spent run of the authorization
        are committed together; a refusal spends nothing."""
        aws = self.settings.aws_lab
        if not aws.enabled:
            raise ApiError(409, "aws_lab_disabled", "The AWS IAM lab is switched off (AWS_LAB_ENABLED is not true).")
        if not aws.live_operations:
            raise ApiError(409, "live_operations_disabled",
                           "Live AWS operations are switched off (AWS_LIVE_OPERATIONS is not true).")
        if lab.name != cloud_constants.LAB_NAME or scenario.target != cloud_constants.LAB_TARGET:
            raise ApiError(409, "target_mismatch", f"'{scenario.id}' runs only in the lab '{cloud_constants.LAB_NAME}'.")
        if authorization_id is None or not confirm_scope_fingerprint:
            raise ApiError(422, "authorization_required",
                           "An AWS IAM lab run needs authorization_id and confirm_scope_fingerprint.")
        script_path = runner.resolve_script(self.settings.scenario_scripts_dir, scenario.execution.script)
        attempts = int(scenario.execution.parameters.get("attempts", 1))
        blocked = self._unverified_recovery(lab.id)
        if blocked is not None:
            # Checked before AWS is touched and before the authorization is used: nothing spent.
            raise ApiError(409, "recovery_required",
                           f"Run {blocked.id} blocks the AWS IAM lab: {cloud_recovery.blocking_reason(blocked)}. "
                           f"No AWS IAM lab run can start until recovery is verified with a successful "
                           f"POST /api/v1/runs/{blocked.id}/cleanup (see docs/aws-iam-lab.md section 5b).")
        in_effect = cloud_recovery.applied_quarantines(self.session, lab.id)
        if in_effect:
            # The lab role is (or may be) quarantined by a response: a new run's pre-flight must
            # never be what decides whether that quarantine is lifted.
            row = in_effect[0]
            raise ApiError(409, "recovery_required",
                           f"Response {row.id} (quarantine_iam_role) is {row.status}. No AWS IAM lab run can "
                           "start until it is rolled back (verified) or its run's cleanup restores the baseline.")

        try:  # serialized with responses, rollbacks, re-checks and cleanups of the lab role
            cloud_ownership.acquire_role(lab.id)
        except cloud_ownership.RoleBusy as exc:
            raise ApiError(409, "lab_role_busy", str(exc)) from None
        try:
            self._acquire(lab.id)
        except BaseException:
            cloud_ownership.release_role(lab.id)
            raise
        try:
            clients = self._clients()
            try:
                identity = clients.identity()
            except AwsAccessError as exc:
                raise ApiError(409, "aws_unavailable", str(exc)) from None
            problem = cloud_experiment.check_identity(identity)
            if problem:
                raise ApiError(409, "aws_identity", problem)
            run_id = uuid.uuid4()
            authorization = CloudLabService(self.session, self.settings, actor=self.actor).authorize_run(
                authorization_id, confirm_fingerprint=confirm_scope_fingerprint, scenario_id=scenario.id,
                attempts=attempts, started_by=self.actor, observed_account=identity.account,
                observed_region=identity.session_region, run_id=run_id,
            )
            account = authorization.account_id
            pre = cloud_experiment.preflight(clients, account, sleep=self.aws_sleep)
            checked_at = _utcnow()
            if not pre["ok"]:
                self.session.rollback()  # nothing spent
                audit.record(self.session, actor=self.actor, action="run.refused", object_type="lab",
                             object_id=str(lab.id), detail={"scenario_id": scenario.id, "reason": "preflight_failed",
                                                            "authorization_id": str(authorization_id),
                                                            "checks": pre["checks"], "probes": pre["probes"],
                                                            "error": pre["error"]})
                self.session.commit()
                raise ApiError(409, "preflight_failed", f"pre-flight check 'iam_lab_baseline' failed: {pre['error']}")
            run = ScenarioRun(
                id=run_id, lab_id=lab.id, scenario_id=scenario.id, scenario_version=scenario.version,
                status=RunStatus.pending.value,
                parameters={"attempts": attempts, "authorization_id": str(authorization.id),
                            # Pre-flight requires no AWSDenyAll. Whether a later one is the
                            # platform's is established from CloudTrail since then (ownership.py).
                            "quarantine_preexisting": False, "checked_at": checked_at.isoformat()},
            )
            self.session.add(run)
            self.session.flush()
            audit.record(self.session, actor=self.actor, action="run.start", object_type="scenario_run",
                         object_id=str(run.id), detail={
                             "scenario_id": scenario.id, "lab_id": str(lab.id), "parameters": dict(run.parameters),
                             "authorization_id": str(authorization.id),
                             "authorization_runs_used": authorization.runs_used,
                             "authorization_max_runs": authorization.max_runs,
                             "scope_fingerprint": authorization.scope_fingerprint,
                             "account": cloud_constants.mask_account(account), "region": identity.session_region,
                             "cloudtrail_lookup_region": cloud_constants.IAM_CLOUDTRAIL_REGION,
                             "role": f"{cloud_constants.ROLE_PATH}{cloud_constants.ROLE_NAME}",
                             "preflight": {"checks": pre["checks"], "probes": pre["probes"]},
                         })
            self.session.commit()
        except BaseException:
            self.session.rollback()
            self._release(lab.id)
            raise
        finally:
            cloud_ownership.release_role(lab.id)

        cloud = CloudRun(clients=clients, account=account, attempts=attempts, authorization_id=authorization.id)
        thread = threading.Thread(
            target=self._run_in_background,
            args=(run_id, lab.id, scenario, None, str(script_path), scenario.target, None),
            kwargs={"cloud": cloud},
            name=f"run-{run_id}",
            daemon=True,
        )
        thread.start()
        return run

    def _unverified_recovery(self, lab_id: uuid.UUID) -> Optional[ScenarioRun]:
        """A run of this lab whose last cleanup needs a person and has not since been
        verified (a later 'restored' cleanup of that same run clears it). The same rule
        blocks a quarantine rollback (app/cloud_lab/recovery.py)."""
        return cloud_recovery.run_needing_recovery(self.session, lab_id)

    def _still_authorized(self, authorization_id: uuid.UUID) -> Optional[str]:
        """Just before the marker is written: the authorization must not be revoked or past
        its end. (Its last run may be spent: this run spent it.)"""
        with Session(self._bind, expire_on_commit=False) as session:
            row = session.get(CloudExperimentAuthorization, authorization_id)
            if row is None or row.status != AuthorizationStatus.active.value:
                return "the authorization was revoked"
            if cloud_aware(row.expires_at) <= _utcnow():
                return "the authorization has expired"
        return None

    def _cloud_for_cleanup(self, run: ScenarioRun) -> CloudRun:
        """AWS access for a cleanup: needs live operations and the run's account, never an
        active authorization (an expired one must not block a return to the baseline)."""
        aws = self.settings.aws_lab
        if not (aws.enabled and aws.live_operations):
            raise ApiError(409, "live_operations_disabled",
                           "Cleanup changes AWS: AWS_LAB_ENABLED and AWS_LIVE_OPERATIONS must be true.")
        try:
            authorization_id = uuid.UUID(str((run.parameters or {}).get("authorization_id")))
        except ValueError:
            raise ApiError(409, "cleanup_unavailable", f"Run {run.id} names no authorization.") from None
        row = self.session.get(CloudExperimentAuthorization, authorization_id)
        if row is None:
            raise ApiError(409, "cleanup_unavailable", f"Run {run.id}'s authorization no longer exists.")
        clients = self._clients()
        try:
            identity = clients.identity()
        except AwsAccessError as exc:
            raise ApiError(409, "aws_unavailable", str(exc)) from None
        problem = cloud_experiment.check_identity(identity)
        if problem or identity.account != row.account_id:
            raise ApiError(409, "aws_identity", problem or "AWS reports another account than the run's.")
        return CloudRun(clients=clients, account=row.account_id, attempts=0, authorization_id=row.id)

    # --- cleanup endpoint -------------------------------------------------
    def cleanup_run(self, run_id: uuid.UUID) -> ScenarioRun:
        run = self.get_run(run_id)
        if run.status in ACTIVE_RUN:
            raise ApiError(409, "run_in_progress", f"Run {run_id} is {run.status}; wait for it to finish.")
        # Cleanup resets the shared target (or recreates the test container): never
        # while another run in the same lab is still using it.
        refuse_while_run_active(
            self.session, run.lab_id, f"Cleanup of run {run_id}",
            "cleanup resets the lab's target and would break that run",
        )
        scenario = self.engine.get(run.scenario_id)
        lab = self.session.get(Lab, run.lab_id)
        if scenario.type == "cloud":
            try:
                with cloud_ownership.role_lock(run.lab_id):
                    return self._cleanup_cloud_run(scenario, run)
            except cloud_ownership.RoleBusy as exc:
                raise ApiError(409, "lab_role_busy", str(exc)) from None
        if lab is not None and is_external(lab):
            # Cleanup restores the target's baseline, so it needs no authorization.
            target = self._resolve(lab).client
        else:
            target = self.target_clients.get(scenario.target)
        if target is None and scenario.target not in self.settings.container_targets:
            raise ApiError(409, "unknown_target", f"'{scenario.target}' is not a configured lab target.")
        self._run_cleanup(self.session, scenario, target, run, trigger="manual")
        run.status = RunStatus.cleaned_up.value
        self.session.commit()
        return run

    def _cleanup_cloud_run(self, scenario: ScenarioDefinition, run: ScenarioRun) -> ScenarioRun:
        # As for responses (response/engine.py): an older run's cleanup must never act on the
        # role state of a run started after it (its marker, its quarantine, its ownership).
        later = ScenarioRun.status.in_(tuple(ACTIVE_RUN))
        if run.started_at is not None:
            later = or_(later, ScenarioRun.started_at > run.started_at)
        superseded = self.session.scalars(select(ScenarioRun).where(
            ScenarioRun.lab_id == run.lab_id, ScenarioRun.id != run.id, later)).first()
        if superseded is not None:
            raise ApiError(409, "run_superseded",
                           f"Run {superseded.id} started after run {run.id}; cleaning up the earlier run would act "
                           f"on the later run's role state. Clean up run {superseded.id} instead.")
        recheck = (run.summary or {}).get(cloud_recovery.RECHECK_KEY) or {}
        if recheck.get("status") == cloud_recovery.RECHECK_DUE:
            after = cloud_aware(datetime.fromisoformat(recheck["after"]))
            if _utcnow() < after:
                raise ApiError(409, "ownership_recheck_pending",
                               f"The ownership re-check of run {run.id} is due after {after:%H:%M} UTC (CloudTrail "
                               "may not yet show every AWSDenyAll write); nothing was changed. Retry then.")
        busy = [row for row in cloud_recovery.quarantines_of_run(self.session, run.id)
                if row.status == ResponseStatus.approved.value]
        if busy:
            # Approved means about to be executed: cleanup would race the attach.
            raise ApiError(409, "response_in_progress",
                           f"Response {busy[0].id} (quarantine_iam_role) is being executed; wait for it.")
        cloud = self._cloud_for_cleanup(run)
        errors = self._run_cleanup(self.session, scenario, None, run, trigger="manual", cloud=cloud)
        if errors:
            self.session.commit()  # the audit row says what failed; the run keeps its status
            raise ApiError(502, "cleanup_failed", "; ".join(f"{k}: {v}" for k, v in errors.items()))
        run.status = RunStatus.cleaned_up.value
        self.session.commit()
        return run

    # --- background -------------------------------------------------------
    def _run_in_background(
        self,
        run_id: uuid.UUID,
        lab_id: uuid.UUID,
        scenario: ScenarioDefinition,
        base_url: Optional[str],
        script_path: Optional[str],
        target_name: str,
        resolved: Optional[ResolvedTarget] = None,
        cloud: Optional[CloudRun] = None,
    ) -> None:
        from pathlib import Path

        # The HTTP target for verification and cleanup: the resolved one (for a
        # registered target, its guarded client), else the configured lab target.
        http_target = resolved.client if resolved is not None else self.target_clients.get(target_name)

        try:
            with Session(self._bind, expire_on_commit=False) as session:
                run = session.get(ScenarioRun, run_id)
                run.status = RunStatus.running.value
                run.started_at = _utcnow()
                session.commit()
                started_at = run.started_at

            # Collect the run's telemetry while it is active (and once more at the end).
            try:
                feeds = self._telemetry_feeds(scenario, resolved, cloud)
            except AwsAccessError as exc:
                self._fail_before_script(run_id, scenario, f"Telemetry source 'cloudtrail' is not available: {exc}")
                return
            for feed in feeds:
                try:
                    feed.source.check()
                except TelemetrySourceError as exc:
                    # A telemetry source cannot be read: do not run the scenario at
                    # all, and never fall back to another source.
                    self._fail_before_script(
                        run_id, scenario, f"Telemetry source '{feed.source.name}' is not available: {exc}"
                    )
                    return
            is_container = scenario.type == "container"
            service = self.settings.container_targets.get(target_name) if is_container else self.settings.telemetry_service
            ctx = RunContext(
                run_id=run_id,
                lab_id=lab_id,
                scenario_id=scenario.id,
                started_at=started_at,
                # A registered target is not one of the lab's containers; the AWS IAM lab has none.
                container_id=None if (cloud is not None or (resolved is not None and resolved.external))
                else self._container_id(service),
            )
            stop = threading.Event()
            cancel = threading.Event()
            telemetry_errors: list[tuple[str, str]] = []
            collector = threading.Thread(
                target=self._collect_loop,
                args=(feeds, ctx, stop, telemetry_errors, cancel),
                name=f"collect-{run_id}",
                daemon=True,
            )
            collector.start()

            if scenario.type == OBSERVATION:
                # No script: only watch the lab for the scenario's duration.
                duration = int(scenario.execution.parameters["duration_seconds"])
                time.sleep(duration)  # collection runs meanwhile in its own thread
                result = runner.RunResult(
                    outcome="completed",
                    summary={"scenario": scenario.id, "observed_seconds": duration, "script": None},
                    error=None,
                )
            elif cloud is not None:
                # In-process, with a handle that can only write the fixed marker and probe.
                handle = cloud_experiment.IamScenarioHandle(
                    cloud.clients, cloud.account, attempts=cloud.attempts, sleep=self.aws_sleep,
                    authorized=lambda: self._still_authorized(cloud.authorization_id),
                )
                result = runner.execute_cloud_script(Path(script_path), handle, scenario.execution.timeout_seconds)
            elif is_container:
                # In-process, with a handle that can only run the fixed marker command.
                handle = runner.ContainerHandle(self.adapter, target_name, service)
                result = runner.execute_container_script(Path(script_path), handle, scenario.execution.timeout_seconds)
            else:
                result = runner.execute_script(
                    Path(script_path), base_url, dict(run.parameters), scenario.execution.timeout_seconds
                )

            stop.set()
            # The loop does a final ingest after stop is set (and, for a late
            # source such as Loki or CloudTrail, polls until the count stops growing).
            collector.join(timeout=30 + max(self._settle_timeout(feed) for feed in feeds))
            if collector.is_alive():
                # Out of time: stop waiting (the settle wait is interruptible) and never
                # leave the collector running behind the run.
                cancel.set()
                collector.join(timeout=COLLECTOR_STOP_SECONDS)
                if not any(name == "collector" for name, _ in telemetry_errors):
                    telemetry_errors.insert(0, ("collector", "telemetry collection did not finish in time"))
                if collector.is_alive():
                    log.error("run %s: the telemetry collector did not stop", run_id)
            if telemetry_errors:
                # The run's evidence is incomplete: record it as failed and do
                # not raise alerts from part of the telemetry.
                failed_source, message = telemetry_errors[0]
                telemetry_error = f"Telemetry source '{failed_source}' failed during the run: {message}"
                if cloud is not None and result.outcome == "failed" and result.error:
                    # The IAM script's own failure (e.g. a refused write) is the cause; the
                    # missing CloudTrail events follow from it.
                    telemetry_error = f"{result.error}; {telemetry_error}"
                result = runner.RunResult(outcome="failed", summary=result.summary, error=telemetry_error)

            # Detection runs over the events collected for this run.
            with Session(self._bind, expire_on_commit=False) as session:
                run = session.get(ScenarioRun, run_id)
                try:
                    if not telemetry_errors:
                        alerts = self.detection.run_for_run(session, run, scenario)
                        if alerts:
                            log.info("run %s raised %d alert(s)", run_id, len(alerts))
                except Exception:
                    log.exception("detection failed for run %s", run_id)

                # Repeat the scenario's check once more, if it names one, and
                # keep the result with the run. Done after collection stops, so
                # this request is not counted as part of the run's evidence.
                summary = result.summary
                verification = run_verification(
                    scenario, http_target, self.settings.lab_test_accounts, result.summary
                )
                if verification is not None:
                    summary = {**(summary or {}), "verification": verification}

                run.finished_at = _utcnow()
                if result.outcome == "completed":
                    # The script finished, but the run is only `completed` when its
                    # evidence is whole: otherwise `incomplete`, with the reasons.
                    shortfalls = run_shortfalls(session, run, scenario, result.summary)
                    outcome = RunStatus.incomplete.value if shortfalls else RunStatus.completed.value
                    run.status = outcome
                    run.summary = summary
                    run.error = ("Run incomplete: " + "; ".join(shortfalls) + ".") if shortfalls else None
                    detail = {"scenario_id": scenario.id, "outcome": outcome, "summary": summary}
                    if shortfalls:
                        detail["error"] = run.error
                    audit.record(
                        session,
                        actor=self.actor,
                        action="run.finish",
                        object_type="scenario_run",
                        object_id=str(run.id),
                        detail=detail,
                    )
                    session.commit()
                else:
                    run.status = RunStatus.failed.value
                    run.error = result.error
                    run.summary = summary
                    audit.record(
                        session,
                        actor=self.actor,
                        action="run.failure",
                        object_type="scenario_run",
                        object_id=str(run.id),
                        detail={
                            "scenario_id": scenario.id,
                            "outcome": "failed",
                            "error": result.error,
                            "summary": summary,
                        },
                    )
                    # Cleanup also runs if a run fails or times out. A cloud run becomes
                    # `failed` only once its cleanup is over (committed together), so nobody
                    # sees it finished, or starts a manual cleanup, while AWS is being reset.
                    if cloud is None:
                        session.commit()
                    if cloud is not None:
                        errors = self._run_cleanup(session, scenario, None, run, trigger="auto", cloud=cloud)
                        if errors:
                            run.error = f"{run.error}; automatic cleanup failed: " + "; ".join(errors.values())
                        session.commit()
                    elif http_target is not None or target_name in self.settings.container_targets:
                        self._run_cleanup(session, scenario, http_target, run, trigger="auto")
                        session.commit()
        except Exception:  # never let a background thread die silently
            log.exception("run %s crashed", run_id)
            cleanup_error = None
            if cloud is not None:
                # Clean up first: the run turns `failed` only after AWS has been reset.
                cleanup_error = self._cleanup_after_crash(run_id, scenario, cloud)
            self._record_crash(run_id, scenario, cleanup_error)
        finally:
            self._release(lab_id)

    # --- telemetry collection --------------------------------------------
    def _settle_timeout(self, feed: Feed) -> float:
        return feed.settle_timeout_seconds if feed.settle_timeout_seconds is not None \
            else self.settings.loki_settle_timeout_seconds

    def _telemetry_feeds(
        self, scenario: ScenarioDefinition, resolved: Optional[ResolvedTarget] = None,
        cloud: Optional[CloudRun] = None,
    ) -> list[Feed]:
        """What to collect for this scenario.

        A registered target: its signed security-event feed, and nothing else
        (CloudAttackLab has no access to its containers).

        Application scenarios: the target's logs from TELEMETRY_SOURCE.
        Container scenarios: the test container's Docker events (base telemetry)
        and, with FALCO_ENABLED, Falco's alerts read from TELEMETRY_SOURCE (extra
        evidence: Falco having nothing to report is not an error).
        """
        if cloud is not None:
            aws = self.settings.aws_lab
            return [
                Feed(
                    CloudTrailSource(cloud.clients.cloudtrail(), cloud.account),
                    what="CloudTrail IAM events",
                    normalizer=normalize_cloudtrail,
                    settle=True,
                    poll_during_run=False,
                    settle_interval_seconds=aws.cloudtrail_settle_interval_seconds,
                    settle_timeout_seconds=aws.cloudtrail_settle_timeout_seconds,
                    start_tolerance_seconds=1.0,  # CloudTrail's eventTime has whole seconds
                    hint="CloudTrail Event history can take up to 15 minutes; check the monitor role's "
                         "cloudtrail:LookupEvents permission.",
                )
            ]
        if resolved is not None and resolved.external:
            return [
                Feed(
                    IntegrationFeedSource(resolved.integration, resolved.target.instance_id),
                    what=f"{resolved.target.name} security events",
                    settle=True,
                    hint="Check the target in Target Management (Verify telemetry).",
                )
            ]
        if scenario.type == OBSERVATION:
            # Everything an attack run of any type would collect.
            source = make_source(self.settings, self.adapter)
            feeds = [
                Feed(
                    source,
                    what=f"{self.settings.telemetry_service} log lines",
                    settle=bool(getattr(source, "late_arriving", False)),
                )
            ]
            for target, service in sorted(self.settings.container_targets.items()):
                container_id = self._container_id(service)
                feeds.append(
                    Feed(
                        DockerEventSource(self.adapter),
                        what="docker events",
                        normalizer=make_docker_event_normalizer(target),
                        required=False,  # normal use may start no process at all
                        settle=True,
                        hint="Check that the backend can reach the Docker daemon.",
                        container_id=container_id,
                    )
                )
                if self.settings.falco_enabled:
                    feeds.append(
                        Feed(
                            make_service_source(self.settings, self.adapter, FALCO_SERVICE),
                            what="falco alerts",
                            normalizer=make_falco_normalizer(target),
                            required=False,
                            settle=True,
                            container_id=container_id,
                        )
                    )
            return feeds
        if scenario.type != "container":
            source = make_source(self.settings, self.adapter)
            return [
                Feed(
                    source,
                    what=f"{self.settings.telemetry_service} log lines",
                    settle=bool(getattr(source, "late_arriving", False)),
                )
            ]
        feeds = [
            Feed(
                DockerEventSource(self.adapter),
                what="docker events",
                normalizer=make_docker_event_normalizer(scenario.target),
                # An event can reach the daemon's log a moment after `docker exec`
                # returns, so poll until the count stops growing.
                settle=True,
                hint="Check that the backend can reach the Docker daemon.",
            )
        ]
        if self.settings.falco_enabled:
            feeds.append(
                Feed(
                    make_service_source(self.settings, self.adapter, FALCO_SERVICE),
                    what="falco alerts",
                    normalizer=make_falco_normalizer(scenario.target),
                    required=False,
                    settle=True,  # Falco reports a moment after the process started
                )
            )
        return feeds

    def _collect_loop(
        self, feeds: list[Feed], ctx: RunContext, stop: threading.Event, errors: list[tuple[str, str]],
        cancel: Optional[threading.Event] = None,
    ) -> None:
        """Ingest telemetry periodically while the run is active, then once more at the end.

        All ingestion is in this one thread, so stored events are never raced. If
        a source cannot be read, (source name, error) is put in `errors` and
        collection stops.
        """
        feed = feeds[0]
        cancel = cancel or threading.Event()

        def wait(seconds: float) -> None:
            # The settle wait ends early, and collection stops, when the run cancels it.
            if cancel.wait(seconds):
                raise CollectionCancelled()

        try:
            while not stop.is_set():
                for feed in feeds:
                    if feed.poll_during_run:
                        self._ingest_once(feed, ctx)
                stop.wait(self.settings.telemetry_collect_interval_seconds)
            # The script has finished: from now on only events up to this moment
            # (plus the grace) belong to the run, however long the settling takes.
            ctx = dataclasses.replace(ctx, until=_utcnow())
            for feed in feeds:
                if not feed.settle:
                    self._ingest_once(feed, ctx)  # final pass after the run stops
                    continue
                # Records reach Loki (or Falco's output) a little late: poll until
                # the count stops growing.
                timeout = self._settle_timeout(feed)
                settled = ingest_until_settled(
                    lambda: self._ingest_once(feed, ctx),
                    interval_seconds=feed.settle_interval_seconds if feed.settle_interval_seconds is not None
                    else self.settings.loki_settle_interval_seconds,
                    timeout_seconds=timeout,
                    empty_is_settled=not feed.required,
                    sleep=wait,
                )
                if feed.required and settled.collected == 0:
                    raise TelemetrySourceError(
                        f"{feed.source.name} returned no {feed.what} for this run "
                        f"after waiting {timeout:g} s. {feed.hint}"
                    )
        except CollectionCancelled:
            log.warning("telemetry collection for run %s was stopped before %s settled", ctx.run_id, feed.source.name)
            errors.append(("collector", f"stopped before {feed.source.name} settled"))
        except TelemetrySourceError as exc:
            log.warning("telemetry source %s failed for run %s: %s", feed.source.name, ctx.run_id, exc)
            errors.append((feed.source.name, str(exc)))
        except Exception as exc:
            log.exception("telemetry collection failed for run %s", ctx.run_id)
            errors.append((feed.source.name, f"{type(exc).__name__}: {exc}"))

    def _ingest_once(self, feed: Feed, ctx: RunContext) -> IngestResult:
        if feed.container_id:
            ctx = dataclasses.replace(ctx, container_id=feed.container_id)
        with Session(self._bind, expire_on_commit=False) as session:
            return TelemetryIngestor(
                session,
                feed.source,
                ctx,
                grace_seconds=self.settings.telemetry_since_grace_seconds,
                normalizer=feed.normalizer,
                start_tolerance_seconds=feed.start_tolerance_seconds,
            ).ingest()

    def _check_falco_running(self) -> None:
        """With FALCO_ENABLED, a container run needs Falco up: refuse (409) otherwise."""
        try:
            containers = self.adapter.status()
        except LabAdapterError as exc:
            raise ApiError(409, "preflight_failed", f"pre-flight check 'falco' failed: {exc}") from exc
        falco = next((c for c in containers if c.service == FALCO_SERVICE), None)
        if falco is None or falco.state != "running":
            state = "missing" if falco is None else falco.state
            raise ApiError(
                409,
                "preflight_failed",
                f"pre-flight check 'falco' failed: FALCO_ENABLED is true but the Falco container is {state}. "
                "Start (or reset) the lab, or set FALCO_ENABLED=false.",
            )

    def _fail_before_script(self, run_id: uuid.UUID, scenario: ScenarioDefinition, error: str) -> None:
        """Mark a run failed before its script ran (nothing was sent to the target)."""
        with Session(self._bind, expire_on_commit=False) as session:
            run = session.get(ScenarioRun, run_id)
            run.status = RunStatus.failed.value
            run.error = error
            run.finished_at = _utcnow()
            audit.record(
                session,
                actor=self.actor,
                action="run.failure",
                object_type="scenario_run",
                object_id=str(run_id),
                detail={"scenario_id": scenario.id, "outcome": "failed", "error": error, "script_ran": False},
            )
            session.commit()

    def _container_id(self, service: Optional[str]) -> Optional[str]:
        try:
            for container in self.adapter.status():
                if container.service == service:
                    return container.container_id or None
        except LabAdapterError:
            return None
        return None

    def _record_crash(self, run_id: uuid.UUID, scenario: ScenarioDefinition,
                      cleanup_error: Optional[str] = None) -> None:
        try:
            with Session(self._bind, expire_on_commit=False) as session:
                run = session.get(ScenarioRun, run_id)
                if run is not None and run.status not in TERMINAL:
                    run.status = RunStatus.failed.value
                    run.error = "the run crashed; see backend logs"
                    if cleanup_error:
                        run.error += f"; automatic cleanup failed: {cleanup_error}"
                    run.finished_at = _utcnow()
                    audit.record(
                        session,
                        actor=self.actor,
                        action="run.failure",
                        object_type="scenario_run",
                        object_id=str(run_id),
                        detail={"scenario_id": scenario.id, "outcome": "crashed"},
                    )
                    session.commit()
        except Exception:
            log.exception("could not record crash for run %s", run_id)

    # --- cleanup steps ----------------------------------------------------
    def _run_cleanup(
        self,
        session: Session,
        scenario: ScenarioDefinition,
        target: Optional[TargetClient],
        run: ScenarioRun,
        *,
        trigger: str,
        cloud: Optional[CloudRun] = None,
    ) -> dict[str, str]:
        """Run the scenario's cleanup steps and audit them. Returns the failed steps (step -> why)."""
        done: list[str] = []
        errors: dict[str, str] = {}
        cloud_results: dict[str, Any] = {}
        for step in scenario.cleanup.steps:
            try:
                if step == "reset_iam_lab_role":
                    self._reset_iam_lab_role(cloud, run, cloud_results)
                else:
                    self._cleanup_step(step, target, scenario)
                done.append(step)
            except (TargetError, LabAdapterError, TargetRefused) as exc:
                errors[step] = str(exc)
                log.warning("cleanup step '%s' failed for run %s: %s", step, run.id, exc)
        # Either step turns the target's rate limit off, so an applied rate limit is now reverted;
        # a target reset also re-enables a suspended test account; a recreated test container
        # undoes stop_container.
        reverted = []
        checker = baseline_checker(target, self.adapter, tuple(self.settings.container_targets.values()))
        if "disable_rate_limit" in done or "reset_target_state" in done:
            reverted += mark_reverted(
                session, lab_id=run.lab_id, trigger=f"cleanup:{trigger}", actor=self.actor,
                actions=("temporary_rate_limit",), checker=checker,
            )
        if "reset_target_state" in done:
            # The target's reset re-enables every test account: a suspension is undone.
            reverted += mark_reverted(
                session, lab_id=run.lab_id, trigger=f"cleanup:{trigger}", actor=self.actor,
                actions=("suspend_test_account",), checker=checker,
            )
        if "recreate_test_container" in done:
            reverted += mark_reverted(
                session, lab_id=run.lab_id, trigger=f"cleanup:{trigger}", actor=self.actor,
                actions=("stop_container",), checker=checker,
            )
        if "reset_iam_lab_role" in done:
            # Only a 'restored' cleanup gets here: the marker proven gone, AWSDenyAll detached
            # where the captured pre-state allowed it, the baseline verified twice, probes BASELINE.
            restored = cloud_results.get("reset_iam_lab_role") or {}
            reverted += mark_reverted(
                session, lab_id=run.lab_id, trigger=f"cleanup:{trigger}", actor=self.actor,
                actions=(cloud_recovery.QUARANTINE_ACTION,),
                checker=lambda row: {"outcome": "passed", "check": "reset_iam_lab_role",
                                     "stage": restored.get("stage"), "quarantined": restored.get("quarantined"),
                                     "baseline_ok": restored.get("baseline_ok"), "probes": restored.get("probes"),
                                     "read_as": "cal-d4-monitor"},
            )
        audit.record(
            session,
            actor=self.actor,
            action="cleanup",
            object_type="scenario_run",
            object_id=str(run.id),
            detail={
                "scenario_id": scenario.id,
                "trigger": trigger,
                "steps_done": done,
                "steps_failed": errors,
                "responses_reverted": [str(row.id) for row in reverted],
                "outcome": "success" if not errors else "partial",
                **({"cloud": cloud_results} if cloud_results else {}),
            },
        )
        return errors

    def _reset_iam_lab_role(self, cloud: Optional[CloudRun], run: ScenarioRun, sink: dict[str, Any]) -> None:
        """Run the fixed cleanup and keep where it stopped, on the audit row (`sink`) and on
        the run (`summary.cleanup`), whether it succeeded or not."""
        if cloud is None:
            raise TargetError("no AWS access for the AWS IAM lab")
        try:  # the automatic cleanup waits for a response or re-check in progress; re-entrant
            cloud_ownership.acquire_role(run.lab_id, wait=600)
        except cloud_ownership.RoleBusy as exc:
            raise TargetError(str(exc)) from None
        try:
            self._reset_iam_lab_role_locked(cloud, run, sink)
        finally:
            cloud_ownership.release_role(run.lab_id)

    def _recheck_ownership_locked(self, cloud: CloudRun, run: ScenarioRun, sink: dict[str, Any]) -> None:
        """The ownership re-check after a detach (cloud_lab/ownership.py, point 3). Returns when
        it confirms `owned` over the whole window; otherwise records why and raises. A foreign,
        missing or unidentified write puts AWSDenyAll back (fail-closed) for a person to decide."""
        session = object_session(run) or self.session
        now = _utcnow()
        verdict = cloud_ownership.assess(session, run, cloud.clients.cloudtrail, now=now,
                                         settle_seconds=self.settings.aws_lab.ownership_settle_seconds)
        if verdict["verdict"] == cloud_ownership.OWNED:
            cloud_recovery.record_recheck(run, cloud_recovery.RECHECK_CONFIRMED, verdict, now=now)
            sink["ownership_recheck"] = {"status": cloud_recovery.RECHECK_CONFIRMED, "reason": verdict["reason"]}
            return
        if verdict["verdict"] == cloud_ownership.PENDING:
            cloud_recovery.record_recheck(run, cloud_recovery.RECHECK_DUE, verdict, now=now)
            sink["ownership_recheck"] = {"status": cloud_recovery.RECHECK_DUE, "reason": verdict["reason"]}
            raise TargetError(f"the ownership re-check after the detach is not possible yet ({verdict['reason']}); "
                              f"nothing was changed. Retry POST /api/v1/runs/{run.id}/cleanup later.")
        cloud_recovery.record_recheck(run, cloud_recovery.RECHECK_FAILED, verdict, now=now)
        ledger = cloud_ownership.Ledger(session, run.id, actor=self.actor, by="recheck")
        result = cloud_experiment._fail_closed(
            cloud.clients, cloud.account, cause=cloud_experiment.OWNERSHIP_RECHECK_FAILED,
            error=verdict.get("reason") or "ownership not confirmed", steps=[], sleep=self.aws_sleep, ledger=ledger)
        state = {"outcome": "partial", "stage": result["stage"], "cause": result["cause"], "requires_manual": True,
                 "quarantined": result["quarantined"], "baseline_ok": result["baseline_ok"], "error": result["error"],
                 "at": now.isoformat(), "probes": (result.get("probes") or {}).get("probes"),
                 "ownership": {"verdict": verdict.get("verdict"), "basis": verdict.get("reason"),
                               "foreign": verdict.get("foreign"), "missing": verdict.get("missing"),
                               "unidentified": verdict.get("unidentified")},
                 "recovery": cloud_experiment.recovery_steps(result["stage"], result["cause"], result["quarantined"],
                                                             run.id),
                 "verified_by": None}
        sink["ownership_recheck"] = {"status": cloud_recovery.RECHECK_FAILED, **state, "steps": result["steps"]}
        run.summary = {**(run.summary or {}), "cleanup": state}
        raise TargetError(cleanup_failure_text(state, run.id))

    def _reset_iam_lab_role_locked(self, cloud: CloudRun, run: ScenarioRun, sink: dict[str, Any]) -> None:
        session = object_session(run) or self.session
        if cloud_recovery.recheck_due(run):
            self._recheck_ownership_locked(cloud, run, sink)  # raises unless `owned` is confirmed
        # Whether AWSDenyAll may be lifted: only when CloudTrail establishes it is the platform's
        # (cloud_lab/ownership.py); every AWSDenyAll write this cleanup makes is recorded.
        decision = cloud_recovery.cleanup_decision(
            session, run, cloud.clients.cloudtrail, now=_utcnow(),
            settle_seconds=self.settings.aws_lab.ownership_settle_seconds)
        ledger = cloud_ownership.Ledger(session, run.id, actor=self.actor, by="cleanup")
        result = cloud_experiment.reset_lab_role(
            cloud.clients, cloud.account, sleep=self.aws_sleep, quarantine_preexisting=decision["preexisting"],
            keep_quarantine=decision["keep"], ledger=ledger,
        )
        if result["stage"] == "pre_state_unknown" and decision["cause"]:
            # AWSDenyAll kept because its ownership is not established: retry later, or a person.
            result = {**result, "cause": decision["cause"],
                      "requires_manual": decision["cause"] == cloud_recovery.OWNERSHIP_AMBIGUOUS,
                      "error": f"{decision['cause']}: {decision['basis']}; AWSDenyAll stays attached"}
        probed = result.get("probes") or {}
        verdict = decision["ownership"] or {}
        state = {"outcome": "success" if result["ok"] else "partial", "stage": result["stage"],
                 "quarantine_preexisting": decision["preexisting"],
                 "ownership": {"verdict": verdict.get("verdict"), "basis": decision["basis"],
                               "platform_writes": verdict.get("platform_writes"),
                               "foreign": verdict.get("foreign"), "missing": verdict.get("missing"),
                               "unidentified": verdict.get("unidentified"),
                               "retry_after": verdict.get("retry_after")},
                 "independent_quarantine": result.get("independent_quarantine", False),
                 "cause": result["cause"], "requires_manual": result["requires_manual"],
                 "quarantined": result["quarantined"], "baseline_ok": result["baseline_ok"],
                 "error": result["error"], "at": _utcnow().isoformat(),
                 # allow/deny/error-code per probe only: nothing account-specific
                 "probes": probed.get("probes") or None, "probe_tries": probed.get("tries"),
                 "verified_by": self.actor if result["ok"] else None}
        if result["requires_manual"] or result["cause"] == cloud_recovery.OWNERSHIP_PENDING:
            state["recovery"] = cloud_experiment.recovery_steps(
                result["stage"], result["cause"], result["quarantined"], run.id)
        elif state["independent_quarantine"]:
            state["recovery"] = list(cloud_experiment.INDEPENDENT_QUARANTINE_STEPS)
        sink["reset_iam_lab_role"] = {**state, "steps": result["steps"], "probes": result["probes"]}
        run.summary = {**(run.summary or {}), "cleanup": state}  # a new dict, so the change is saved
        if result["ok"] and result.get("lifted"):
            # Detached on an `owned` verdict: re-check once CloudTrail has caught up (ownership.py, 3).
            cloud_recovery.require_recheck(run, detached_at=_utcnow(), by="cleanup",
                                           settle_seconds=self.settings.aws_lab.ownership_settle_seconds)
            state["ownership_recheck_after"] = run.summary[cloud_recovery.RECHECK_KEY]["after"]
            run.summary = {**run.summary, "cleanup": state}
        elif result["ok"] and (run.summary.get(cloud_recovery.RECHECK_KEY) or {}).get("status") == \
                cloud_recovery.RECHECK_FAILED:
            # A person resolved the failed re-check and this cleanup verified the baseline.
            run.summary = {**run.summary, cloud_recovery.RECHECK_KEY: {
                **run.summary[cloud_recovery.RECHECK_KEY], "status": "resolved", "resolved_at": _utcnow().isoformat()}}
        if not result["ok"]:
            raise TargetError(cleanup_failure_text(state, run.id))

    def _cleanup_after_crash(self, run_id: uuid.UUID, scenario: ScenarioDefinition,
                             cloud: CloudRun) -> Optional[str]:
        """A crashed cloud run may have written the marker: return the role to its baseline.
        Returns why the cleanup did not finish, or None."""
        try:
            with Session(self._bind, expire_on_commit=False) as session:
                run = session.get(ScenarioRun, run_id)
                if run is None:
                    return None
                errors = self._run_cleanup(session, scenario, None, run, trigger="auto", cloud=cloud)
                session.commit()
                return "; ".join(errors.values()) or None
        except Exception:
            log.exception("cleanup after the crash of run %s failed", run_id)
            return "the cleanup itself crashed; see backend logs"

    def _cleanup_step(self, step: str, target: Optional[TargetClient], scenario: ScenarioDefinition) -> None:
        if step in ("disable_rate_limit", "reset_target_state") and target is None:
            raise TargetError(f"'{scenario.target}' has no HTTP control endpoints for '{step}'")
        if step == "disable_rate_limit":
            target.set_rate_limit(enabled=False)
        elif step == "reset_target_state":
            target.reset()
        elif step == "recreate_test_container":
            service = self.settings.container_targets.get(scenario.target)
            if service is None:
                raise TargetError(f"'{scenario.target}' is not a container target")
            # A fresh test container: back to the baseline (undoes a stop_container).
            self.adapter.recreate_service(service)
        else:
            log.warning("unknown cleanup step '%s'; skipping", step)

    def _resolve(self, lab: Lab) -> ResolvedTarget:
        resolved = resolve_lab_target(
            self.session, lab, self.settings, self.target_clients, self.guard, self.client_factory
        )
        if resolved is None:
            raise ApiError(409, "unknown_target", f"'{lab.target}' is not a configured lab target.")
        return resolved

    # --- one active run per lab ------------------------------------------
    def _acquire(self, lab_id: uuid.UUID) -> None:
        with _active_lock:
            if lab_id in _active_labs:
                raise ApiError(409, "run_in_progress", f"Lab {lab_id} already has a run in progress.")
            # Also guard against a leftover active run row (e.g. after a restart).
            existing = self.session.scalars(
                select(ScenarioRun).where(
                    ScenarioRun.lab_id == lab_id, ScenarioRun.status.in_(ACTIVE_RUN)
                )
            ).first()
            if existing is not None:
                raise ApiError(409, "run_in_progress", f"Lab {lab_id} already has a run in progress.")
            _active_labs.add(lab_id)

    def _release(self, lab_id: uuid.UUID) -> None:
        with _active_lock:
            _active_labs.discard(lab_id)


def run_shortfalls(
    session: Session, run: ScenarioRun, scenario: ScenarioDefinition, summary: Optional[dict[str, Any]]
) -> list[str]:
    """Why a run whose script finished still cannot count as `completed`. Empty if it can.

    - an expected_telemetry item of the scenario was not met (fewer events of that
      source and type were collected for the run than its min_count);
    - the script reported request errors (requests that got no answer at all).
    """
    reasons: list[str] = []
    counts = Counter(
        (source, event_type)
        for source, event_type in session.execute(
            select(Event.source, Event.event_type).where(Event.run_id == run.id)
        )
    )
    for item in scenario.expected_telemetry:
        got = counts.get((item.source, item.event_type), 0)
        if got < item.min_count:
            reasons.append(
                f"expected at least {item.min_count} {item.source} {item.event_type} event(s), collected {got}"
            )
    errors = (summary or {}).get("errors")
    if isinstance(errors, int) and not isinstance(errors, bool) and errors > 0:
        reasons.append(f"the script reported {errors} request error(s) (requests the target never answered)")
    return reasons


def _utcnow():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)
