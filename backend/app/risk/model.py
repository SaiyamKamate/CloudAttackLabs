"""The risk model: weights, caps and levels, read from a versioned YAML file.

The default is `risk_model.yaml` next to this module (shipped with the backend);
RISK_MODEL_FILE points to another file. The file is validated strictly: an
unknown key, a missing factor, levels out of order or an out-of-range number
is refused with a message saying which, so a typo never silently changes scores.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

DEFAULT_MODEL_FILE = Path(__file__).with_name("risk_model.yaml")

SEVERITIES = ("info", "low", "medium", "high", "critical")
CRITICALITIES = ("low", "medium", "high", "critical")

Points = Annotated[int, Field(ge=-100, le=100)]
Cap = Annotated[int, Field(ge=0, le=100)]


class RiskModelError(Exception):
    """The risk model file is missing or invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Level(_Strict):
    name: Annotated[str, Field(pattern=r"^[a-z][a-z_]{1,19}$")]
    min_score: Annotated[int, Field(ge=0, le=100)]


class SeverityFactor(_Strict):
    points: dict[str, Points]

    @field_validator("points")
    @classmethod
    def _every_severity(cls, value: dict[str, int]) -> dict[str, int]:
        if set(value) != set(SEVERITIES):
            raise ValueError(f"needs points for exactly these severities: {', '.join(SEVERITIES)}")
        return value


class VolumeFactor(_Strict):
    points_per_event: Annotated[int, Field(ge=0, le=20)]
    max_points: Cap


class CorrelatedAlertsFactor(_Strict):
    points_per_alert: Annotated[int, Field(ge=0, le=50)]
    max_points: Cap


class AssetCriticalityFactor(_Strict):
    points: dict[str, Points]
    bundled_lab: Literal["low", "medium", "high", "critical"]

    @field_validator("points")
    @classmethod
    def _every_criticality(cls, value: dict[str, int]) -> dict[str, int]:
        if set(value) != set(CRITICALITIES):
            raise ValueError(f"needs points for exactly these criticalities: {', '.join(CRITICALITIES)}")
        return value


class OngoingActivityFactor(_Strict):
    window_minutes: Annotated[int, Field(ge=1, le=1440)]
    points: Cap


class VerifiedResponseFactor(_Strict):
    points: Cap  # subtracted while a verified response is applied


class Factors(_Strict):
    severity: SeverityFactor
    volume: VolumeFactor
    correlated_alerts: CorrelatedAlertsFactor
    asset_criticality: AssetCriticalityFactor
    ongoing_activity: OngoingActivityFactor
    verified_response: VerifiedResponseFactor


class RiskModel(_Strict):
    version: Annotated[str, Field(pattern=r"^[0-9A-Za-z][0-9A-Za-z.\-]{0,31}$")]
    levels: Annotated[list[Level], Field(min_length=2, max_length=6)]
    factors: Factors
    source: str = ""  # where it was read from; set by load_model, not by the file

    @model_validator(mode="after")
    def _levels_ascending(self) -> "RiskModel":
        if self.levels[0].min_score != 0:
            raise ValueError("the first level must start at min_score 0")
        scores = [level.min_score for level in self.levels]
        if scores != sorted(set(scores)) or len(scores) != len(set(scores)):
            raise ValueError("level min_score values must strictly increase")
        names = [level.name for level in self.levels]
        if len(names) != len(set(names)):
            raise ValueError("level names must be unique")
        return self

    def level_for(self, score: int) -> str:
        """The name of the highest level whose min_score the score reaches."""
        return [level.name for level in self.levels if score >= level.min_score][-1]


def model_file() -> Path:
    return Path(os.environ.get("RISK_MODEL_FILE") or DEFAULT_MODEL_FILE)


def load_model(path: Path) -> RiskModel:
    """Read and validate one model file. Raises RiskModelError with the reason."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RiskModelError(f"cannot read the risk model {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise RiskModelError(f"the risk model {path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise RiskModelError(f"the risk model {path} must be a mapping")
    if "source" in data:
        raise RiskModelError(f"the risk model {path}: 'source' is set by the backend, not the file")
    try:
        return RiskModel(**data, source=str(path))
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'model'}: {err['msg']}" for err in exc.errors()
        )
        raise RiskModelError(f"the risk model {path} is invalid: {problems}") from exc


@lru_cache
def get_risk_model() -> RiskModel:
    """The active model (cached; restart the backend after changing the file)."""
    return load_model(model_file())
