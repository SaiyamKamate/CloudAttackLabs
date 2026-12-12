"""Experiment authorizations for the AWS IAM lab.

Nothing is sent to AWS for the lab unless an admin granted an authorization that
names, exactly:
- one account and one region, both on the configured allow-lists;
- the lab's one fixed IAM role (path and name, constants.py);
- the scenarios it covers, a run budget (at most 3) and an attempt limit (at most 3);
- an end time at most 60 minutes away.

A run then needs `authorize_run`, inside the same transaction that creates the run:
- an operator other than the admin who granted it;
- the scope fingerprint echoed back, which proves the operator was shown this exact scope;
- the account and region AWS itself reports, matching the authorization and the allow-lists;
- at least 20 minutes left, a run left in the budget and attempts within the limit.
One run is spent in that same transaction.

Response approval stays separate (the response engine). `require_active` is what the
response engine asks before it changes AWS; scenario cleanup never needs it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..config import ACCOUNT_ID_PATTERN, Settings
from ..errors import ApiError
from ..models import AuthorizationStatus, CloudExperimentAuthorization, Lab, LabStatus
from . import constants as c

ACTIVE = AuthorizationStatus.active.value
REVOKED = AuthorizationStatus.revoked.value
EXPIRED = AuthorizationStatus.expired.value


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite gives naive datetimes back; every stored time is UTC."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def effective_status(row: CloudExperimentAuthorization, now: Optional[datetime] = None) -> str:
    """active, revoked or expired. An active row whose time or runs are used up is expired."""
    now = now or utcnow()
    if row.status != ACTIVE:
        return row.status
    if aware(row.expires_at) <= now or row.runs_used >= row.max_runs:
        return EXPIRED
    return ACTIVE


def scope_fingerprint(
    *, authorization_id: uuid.UUID, lab_id: uuid.UUID, account_id: str, region: str, role_path: str,
    role_name: str, scenario_ids: list[str], max_runs: int, max_attempts: int, expires_at: datetime,
) -> str:
    """SHA-256 over the whole scope. Any difference (even the id) gives another fingerprint."""
    scope = {
        "authorization_id": str(authorization_id),
        "lab_id": str(lab_id),
        "account_id": account_id,
        "region": region,
        "role_path": role_path,
        "role_name": role_name,
        "scenario_ids": sorted(scenario_ids),
        "max_runs": max_runs,
        "max_attempts": max_attempts,
        "expires_at": aware(expires_at).astimezone(timezone.utc).isoformat(timespec="seconds"),
    }
    canonical = json.dumps(scope, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def fingerprint_of(row: CloudExperimentAuthorization) -> str:
    return scope_fingerprint(
        authorization_id=row.id, lab_id=row.lab_id, account_id=row.account_id, region=row.region,
        role_path=row.role_path, role_name=row.role_name, scenario_ids=list(row.scenario_ids),
        max_runs=row.max_runs, max_attempts=row.max_attempts, expires_at=row.expires_at,
    )


def acknowledgement_text(
    account_id: str, region: str, scenario_ids: list[str], max_runs: int, max_attempts: int, expires_at: datetime
) -> str:
    return (
        f"I confirm that AWS account {c.mask_account(account_id)} is a sandbox account I control. "
        f"I authorize CloudAttackLab to run {', '.join(scenario_ids)} in region {region} against the IAM role "
        f"{c.ROLE_PATH}{c.ROLE_NAME} only: at most {max_runs} run(s) of at most {max_attempts} attempt(s) each, "
        f"until {aware(expires_at).isoformat(timespec='seconds')}."
    )


class CloudLabService:
    def __init__(
        self, session: Session, settings: Settings, *, actor: str = audit.ANONYMOUS_ACTOR,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.session = session
        self.settings = settings
        self.aws = settings.aws_lab
        self.actor = actor
        self.clock = clock

    # --- the lab row ----------------------------------------------------------------
    def find_lab(self) -> Optional[Lab]:
        return self.session.scalars(select(Lab).where(Lab.name == c.LAB_NAME)).first()

    def lab(self) -> Lab:
        """The AWS IAM lab's row, created the first time it is needed (only when enabled)."""
        self._require_enabled()
        lab = self.find_lab()
        if lab is not None:
            if lab.environment != c.LAB_ENVIRONMENT or lab.target != c.LAB_TARGET:
                raise ApiError(
                    409, "lab_name_taken",
                    f"A lab named '{c.LAB_NAME}' exists but is not the AWS IAM lab; rename or remove it first.",
                )
            return lab
        lab = Lab(name=c.LAB_NAME, target=c.LAB_TARGET, environment=c.LAB_ENVIRONMENT,
                  status=LabStatus.created.value)
        self.session.add(lab)
        self.session.flush()
        audit.record(self.session, actor=self.actor, action="cloud_lab.created", object_type="lab",
                     object_id=str(lab.id), detail={"name": lab.name, "environment": lab.environment})
        return lab

    # --- reads ----------------------------------------------------------------------
    def list(self) -> list[CloudExperimentAuthorization]:
        lab = self.find_lab()
        if lab is None:
            return []
        return list(self.session.scalars(
            select(CloudExperimentAuthorization)
            .where(CloudExperimentAuthorization.lab_id == lab.id)
            .order_by(CloudExperimentAuthorization.created_at.desc())
        ))

    def active(self, now: Optional[datetime] = None) -> Optional[CloudExperimentAuthorization]:
        now = now or self.clock()
        return next((row for row in self.list() if effective_status(row, now) == ACTIVE), None)

    def get(self, authorization_id: uuid.UUID) -> CloudExperimentAuthorization:
        row = self.session.get(CloudExperimentAuthorization, authorization_id)
        if row is None:
            raise ApiError(404, "authorization_not_found", f"No AWS lab authorization with id {authorization_id}.")
        return row

    # --- grant and revoke -------------------------------------------------------------
    def grant(
        self, *, account_id: str, region: str, role_path: str, role_name: str, scenario_ids: list[str],
        duration_minutes: int, max_runs: int, max_attempts: int, acknowledgement: bool, granted_by: str,
    ) -> CloudExperimentAuthorization:
        self._require_enabled()
        if not acknowledgement:
            raise ApiError(422, "acknowledgement_required",
                           "Confirm that the account is a sandbox you control and that you authorize this scope.")
        self._check_account(account_id)
        self._check_region(region)
        if role_path != c.ROLE_PATH or role_name != c.ROLE_NAME:
            raise ApiError(422, "role_not_allowed",
                           f"The AWS lab acts only on the IAM role {c.ROLE_PATH}{c.ROLE_NAME}.")
        scenario_ids = sorted(set(scenario_ids))
        wrong = [s for s in scenario_ids if s not in c.SCENARIOS]
        if not scenario_ids or wrong:
            raise ApiError(422, "scenario_not_allowed",
                           f"Not an AWS lab scenario: {', '.join(wrong) or 'none given'}. "
                           f"Allowed: {', '.join(c.SCENARIOS)}.")
        _bounded("duration_minutes", duration_minutes, 1, c.MAX_AUTHORIZATION_MINUTES)
        _bounded("max_runs", max_runs, 1, c.MAX_RUNS)
        _bounded("max_attempts", max_attempts, 1, c.MAX_ATTEMPTS)

        lab = self.lab()
        # Serialize grants for this lab (PostgreSQL row lock), then retire rows that are
        # still marked active but are used up, so the partial unique index allows a new one.
        self.session.scalars(select(Lab).where(Lab.id == lab.id).with_for_update()).one()
        now = self.clock()
        for row in self.session.scalars(
            select(CloudExperimentAuthorization)
            .where(CloudExperimentAuthorization.lab_id == lab.id, CloudExperimentAuthorization.status == ACTIVE)
            .with_for_update()
        ):
            if effective_status(row, now) == EXPIRED:
                row.status = EXPIRED
                audit.record(self.session, actor=self.actor, action="cloud_authorization.expired",
                             object_type="cloud_authorization", object_id=str(row.id),
                             detail={"runs_used": row.runs_used, "max_runs": row.max_runs})
            else:
                raise ApiError(409, "authorization_active",
                               f"Authorization {row.id} is active until "
                               f"{aware(row.expires_at).isoformat(timespec='seconds')}; revoke it first.")
        self.session.flush()

        authorization_id = uuid.uuid4()
        expires_at = now + timedelta(minutes=duration_minutes)
        row = CloudExperimentAuthorization(
            id=authorization_id, lab_id=lab.id, status=ACTIVE, account_id=account_id, region=region,
            role_path=c.ROLE_PATH, role_name=c.ROLE_NAME, scenario_ids=scenario_ids, max_runs=max_runs,
            runs_used=0, max_attempts=max_attempts, granted_by=granted_by, created_at=now, expires_at=expires_at,
            acknowledgement=acknowledgement_text(account_id, region, scenario_ids, max_runs, max_attempts, expires_at),
            scope_fingerprint=scope_fingerprint(
                authorization_id=authorization_id, lab_id=lab.id, account_id=account_id, region=region,
                role_path=c.ROLE_PATH, role_name=c.ROLE_NAME, scenario_ids=scenario_ids, max_runs=max_runs,
                max_attempts=max_attempts, expires_at=expires_at,
            ),
        )
        self.session.add(row)
        self.session.flush()
        audit.record(self.session, actor=self.actor, action="cloud_authorization.granted",
                     object_type="cloud_authorization", object_id=str(row.id), detail=self._detail(row))
        self.session.commit()
        return row

    def revoke(self, authorization_id: uuid.UUID, *, revoked_by: str, reason: Optional[str] = None
               ) -> CloudExperimentAuthorization:
        """Revoking only reduces what may happen, so it works even with the AWS lab disabled."""
        row = self.get(authorization_id)
        if effective_status(row, self.clock()) != ACTIVE:
            raise ApiError(409, "authorization_not_active",
                           f"Authorization {row.id} is {effective_status(row, self.clock())}.")
        row.status = REVOKED
        row.revoked_at = self.clock()
        row.revoked_by = revoked_by
        row.revoke_reason = (reason or "")[:500] or None
        audit.record(self.session, actor=self.actor, action="cloud_authorization.revoked",
                     object_type="cloud_authorization", object_id=str(row.id),
                     detail={"revoked_by": revoked_by, "reason": row.revoke_reason})
        self.session.commit()
        return row

    # --- use ------------------------------------------------------------------------
    def authorize_run(
        self, authorization_id: uuid.UUID, *, confirm_fingerprint: str, scenario_id: str, attempts: int,
        started_by: str, observed_account: str, observed_region: str, run_id: Optional[uuid.UUID] = None,
    ) -> CloudExperimentAuthorization:
        """Check everything a run needs and spend one run. Does not commit: the caller
        commits together with the run row, so a refused or failed start spends nothing."""
        self._require_enabled()
        if not self.aws.live_operations:
            raise ApiError(409, "live_operations_disabled",
                           "Live AWS operations are switched off (AWS_LIVE_OPERATIONS is not true).")
        row = self.session.scalars(
            select(CloudExperimentAuthorization)
            .where(CloudExperimentAuthorization.id == authorization_id)
            .with_for_update()
        ).first()
        lab = self.find_lab()
        if row is None or lab is None or row.lab_id != lab.id:
            raise ApiError(404, "authorization_not_found", f"No AWS lab authorization with id {authorization_id}.")
        now = self.clock()
        status = effective_status(row, now)
        if status != ACTIVE:
            raise ApiError(409, "not_authorized", f"Authorization {row.id} is {status}.")
        remaining = aware(row.expires_at) - now
        if remaining < timedelta(minutes=c.MIN_MINUTES_TO_START):
            raise ApiError(409, "authorization_ending",
                           f"Authorization {row.id} has {int(remaining.total_seconds() // 60)} minute(s) left; "
                           f"a run needs at least {c.MIN_MINUTES_TO_START}. Revoke it and grant a new one.")
        if not isinstance(confirm_fingerprint, str) or not hmac.compare_digest(
            confirm_fingerprint.encode("utf-8"), fingerprint_of(row).encode("utf-8")
        ):
            raise ApiError(409, "scope_not_confirmed",
                           "The confirmed scope does not match this authorization. Review its scope and confirm again.")
        if started_by == row.granted_by:
            raise ApiError(403, "separation_of_duties",
                           "The admin who granted this authorization cannot start its runs; another operator must.")
        if scenario_id not in row.scenario_ids:
            raise ApiError(409, "scenario_not_authorized",
                           f"Authorization {row.id} does not cover '{scenario_id}'.")
        if not (type(attempts) is int and 1 <= attempts <= row.max_attempts):
            raise ApiError(409, "attempts_not_authorized",
                           f"The run needs {attempts} attempt(s); authorization {row.id} allows at most "
                           f"{row.max_attempts}.")
        if observed_account != row.account_id or observed_account not in self.aws.allowed_accounts:
            raise ApiError(409, "account_mismatch",
                           "The AWS account in use is not the authorized, allow-listed account.")
        if observed_region != row.region or observed_region not in self.aws.allowed_regions:
            raise ApiError(409, "region_mismatch",
                           f"Region '{observed_region}' is not the authorized, allow-listed region.")
        row.runs_used += 1
        audit.record(self.session, actor=self.actor, action="cloud_authorization.used",
                     object_type="cloud_authorization", object_id=str(row.id),
                     detail={"run_id": str(run_id) if run_id else None, "scenario_id": scenario_id,
                             "attempts": attempts, "started_by": started_by,
                             "runs_used": row.runs_used, "max_runs": row.max_runs})
        return row

    def require_active(self) -> CloudExperimentAuthorization:
        """For changes to AWS after a run (approve, execute, rollback). Cleanup never calls this."""
        row = self.active()
        if row is None:
            raise ApiError(409, "not_authorized",
                           "The AWS IAM lab has no active authorization. An admin must grant one first.")
        return row

    # --- helpers --------------------------------------------------------------------
    def _require_enabled(self) -> None:
        if not self.aws.enabled:
            raise ApiError(409, "aws_lab_disabled", "The AWS IAM lab is switched off (AWS_LAB_ENABLED is not true).")

    def _check_account(self, account_id: str) -> None:
        if not isinstance(account_id, str) or not ACCOUNT_ID_PATTERN.match(account_id):
            raise ApiError(422, "invalid_account", "account_id must be a 12-digit AWS account id.")
        if account_id not in self.aws.allowed_accounts:
            raise ApiError(422, "account_not_allowed", "That AWS account is not on AWS_ALLOWED_ACCOUNTS.")

    def _check_region(self, region: str) -> None:
        if region not in self.aws.allowed_regions:
            raise ApiError(422, "region_not_allowed", f"Region '{region}' is not on AWS_ALLOWED_REGIONS.")

    @staticmethod
    def _detail(row: CloudExperimentAuthorization) -> dict:
        return {
            "account": c.mask_account(row.account_id), "region": row.region,
            "role": f"{row.role_path}{row.role_name}", "scenario_ids": list(row.scenario_ids),
            "max_runs": row.max_runs, "max_attempts": row.max_attempts, "granted_by": row.granted_by,
            "expires_at": aware(row.expires_at).isoformat(), "scope_fingerprint": row.scope_fingerprint,
        }


def _bounded(name: str, value: int, low: int, high: int) -> None:
    if not (type(value) is int and low <= value <= high):
        raise ApiError(422, f"invalid_{name}", f"{name} must be a whole number from {low} to {high}.")
