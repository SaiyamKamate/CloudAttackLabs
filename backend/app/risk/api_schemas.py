"""Response bodies for the risk endpoints (docs/api-contract.md, "Risk")."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class FactorOut(BaseModel):
    key: str
    points: int
    value: Any = None
    reason: str


class AssessmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    assessed_at: datetime
    trigger: str            # new_alert, response_verified, response_reverted, manual, model_changed, migrated
    actor: str
    score: int
    level: str
    previous_score: Optional[int]
    model_version: str      # "legacy" for a score from before the risk engine
    factors: list[FactorOut]
    explanation: str


class IncidentRiskOut(BaseModel):
    """The incident's current risk and its whole history, oldest first (the trend)."""

    incident_id: UUID
    score: Optional[int]
    level: Optional[str]
    explanation: Optional[str]
    model_version: Optional[str]
    history: list[AssessmentOut]


class LevelOut(BaseModel):
    name: str
    min_score: int


class RiskModelOut(BaseModel):
    version: str
    source: str
    levels: list[LevelOut]
    factors: dict[str, Any]


class RiskSummaryOut(BaseModel):
    model_version: str
    open_incidents: int
    by_level: dict[str, int]     # open incidents per level, every level of the model listed
    unscored: int                # open incidents without a score
    # Open incidents with alerts whose latest assessment used another model version
    # (the ones POST /risk/reassess would update).
    assessed_with_older_model: int


class ReassessedIncident(BaseModel):
    id: UUID
    score: int
    level: str


class ReassessOpenOut(BaseModel):
    model_version: str
    reassessed: list[ReassessedIncident]
