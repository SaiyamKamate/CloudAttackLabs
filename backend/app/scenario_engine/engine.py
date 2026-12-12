"""Loads every scenario file in the scenarios directory.

The allowed targets come from the lab configuration (set once at construction),
never from a request, so a scenario can never name a target outside the lab. A
file that fails validation is skipped and logged, and never becomes runnable.
"""
from __future__ import annotations

import logging
from pathlib import Path

from ..errors import ApiError
from ..schemas.scenario import ScenarioDefinition, ScenarioError, load_scenario

log = logging.getLogger("cloudattacklab.scenarios")

# Cloud targets a cloud scenario may name. Only listed when that cloud lab is enabled.
KNOWN_CLOUD_TARGETS = frozenset({"aws_iam"})


class ScenarioEngine:
    def __init__(
        self, scenarios_dir: Path, allowed_targets: set[str], container_targets: set[str] = frozenset(),
        cloud_targets: set[str] = frozenset(),
    ) -> None:
        self.scenarios_dir = Path(scenarios_dir)
        self.allowed_targets = set(allowed_targets)
        # Enabled cloud targets (AWS_LAB_ENABLED). A cloud scenario for a disabled one is
        # not offered at all, so nothing changes for anyone who does not use the cloud lab.
        self.cloud_targets = set(cloud_targets) & KNOWN_CLOUD_TARGETS
        # Which of the allowed targets are containers. A `container` scenario must
        # name one of these, and an `application` scenario must not.
        self.container_targets = set(container_targets)

    def load_all(self) -> dict[str, ScenarioDefinition]:
        """Every valid scenario, keyed by id. Invalid files are skipped and logged."""
        valid: dict[str, ScenarioDefinition] = {}
        if not self.scenarios_dir.is_dir():
            log.warning("scenarios directory not found: %s", self.scenarios_dir)
            return valid
        for path in sorted(self.scenarios_dir.glob("*.yaml")):
            try:
                scenario = load_scenario(path, self.allowed_targets | KNOWN_CLOUD_TARGETS)
                self._check_target_kind(path, scenario)
            except ScenarioError as exc:
                log.warning("skipping invalid scenario %s: %s", path.name, exc)
                continue
            if scenario.type == "cloud" and scenario.target not in self.cloud_targets:
                log.debug("cloud scenario %s not offered: its lab is not enabled", path.name)
                continue
            valid[scenario.id] = scenario
        return valid

    def _check_target_kind(self, path: Path, scenario: ScenarioDefinition) -> None:
        is_container_target = scenario.target in self.container_targets
        is_cloud_target = scenario.target in KNOWN_CLOUD_TARGETS
        if (scenario.type == "cloud") != is_cloud_target:
            raise ScenarioError(f"{path.name}: only a cloud scenario may target {sorted(KNOWN_CLOUD_TARGETS)}, "
                                "and a cloud scenario must target one")
        if scenario.type == "container" and not is_container_target:
            raise ScenarioError(
                f"{path.name}: a container scenario must target a container target {sorted(self.container_targets)}"
            )
        if scenario.type != "container" and is_container_target:
            raise ScenarioError(f"{path.name}: only a container scenario may target '{scenario.target}'")

    def list(self) -> list[ScenarioDefinition]:
        return list(self.load_all().values())

    def get(self, scenario_id: str) -> ScenarioDefinition:
        scenario = self.load_all().get(scenario_id)
        if scenario is None:
            raise ApiError(404, "scenario_not_found", f"No valid scenario named '{scenario_id}'.")
        return scenario
