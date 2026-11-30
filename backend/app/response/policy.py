"""The response policy: approval rules, execution limits and recommendation rules.

Read from `response_policies.yaml` next to this module, or RESPONSE_POLICY_FILE.
Validated strictly, like the risk model: an unknown key, an unknown action, a
parameter the catalog refuses or approval switched off is refused with the
reason, and the backend does not start.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..errors import ApiError
from .catalog import CATALOG

DEFAULT_POLICY_FILE = Path(__file__).with_name("response_policies.yaml")
RISK_LEVELS = ("low", "medium", "high", "critical")


class ResponsePolicyError(Exception):
    """The response policy file is missing or invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ApprovalRule(_Strict):
    approvals_required: Annotated[int, Field(ge=1, le=2)] = 1
    separation_of_duties: bool = False
    expires_after_minutes: Annotated[int, Field(ge=1, le=1440)] = 30


class ApprovalOverride(_Strict):
    approvals_required: Optional[Annotated[int, Field(ge=1, le=2)]] = None
    separation_of_duties: Optional[bool] = None
    expires_after_minutes: Optional[Annotated[int, Field(ge=1, le=1440)]] = None


class Approval(_Strict):
    default: ApprovalRule
    disruptive: ApprovalOverride = ApprovalOverride()
    admin_override: bool = True


class Limits(_Strict):
    max_executions_per_incident_per_hour: Annotated[int, Field(ge=1, le=100)] = 5


class RecommendationRule(_Strict):
    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
    rule_ids: Annotated[list[str], Field(min_length=1)]
    min_risk_level: Literal["low", "medium", "high", "critical"] = "low"
    action: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    priority: Annotated[int, Field(ge=0, le=99)] = 50
    reason: Annotated[str, Field(min_length=10, max_length=500)]

    @field_validator("action")
    @classmethod
    def _known_action(cls, value: str) -> str:
        if value not in CATALOG:
            raise ValueError(f"unknown action '{value}' (the catalog has: {', '.join(sorted(CATALOG))})")
        return value


class ResponsePolicy(_Strict):
    version: Annotated[str, Field(pattern=r"^[0-9A-Za-z][0-9A-Za-z.\-]{0,31}$")]
    approval: Approval
    limits: Limits = Limits()
    recommendations: list[RecommendationRule] = Field(default_factory=list)
    source: str = ""

    def approval_for(self, disruptive: bool) -> ApprovalRule:
        """The effective approval rule for an action."""
        rule = self.approval.default
        if disruptive:
            override = {k: v for k, v in self.approval.disruptive.model_dump().items() if v is not None}
            rule = rule.model_copy(update=override)
        return rule


def policy_file() -> Path:
    return Path(os.environ.get("RESPONSE_POLICY_FILE") or DEFAULT_POLICY_FILE)


def load_policy(path: Path) -> ResponsePolicy:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ResponsePolicyError(f"cannot read the response policy {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ResponsePolicyError(f"the response policy {path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ResponsePolicyError(f"the response policy {path} must be a mapping")
    if "source" in data:
        raise ResponsePolicyError(f"the response policy {path}: 'source' is set by the backend, not the file")
    try:
        policy = ResponsePolicy(**data, source=str(path))
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'policy'}: {err['msg']}" for err in exc.errors()
        )
        raise ResponsePolicyError(f"the response policy {path} is invalid: {problems}") from exc
    seen: set[str] = set()
    for rule in policy.recommendations:
        if rule.id in seen:
            raise ResponsePolicyError(f"the response policy {path}: recommendation id '{rule.id}' is used twice")
        seen.add(rule.id)
        try:
            CATALOG[rule.action].validate_parameters(dict(rule.parameters))
        except ApiError as exc:
            raise ResponsePolicyError(f"the response policy {path}: recommendation '{rule.id}': {exc.detail}") from exc
    return policy


@lru_cache
def get_response_policy() -> ResponsePolicy:
    """The active policy (cached; rebuild and restart the backend after changing the file)."""
    return load_policy(policy_file())
