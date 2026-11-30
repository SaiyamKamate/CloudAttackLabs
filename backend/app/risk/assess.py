"""assess(): one incident snapshot + the risk model -> an explained assessment.

Pure: no database, no clock. The same snapshot and model always give the same
result, and the score is exactly the sum of the listed factors' points, limited
to 0-100. Every factor states its input value and a sentence saying why.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .model import SEVERITIES, RiskModel

DISCLAIMER = (
    "This score is a simple rule of thumb for comparing incidents inside this lab. "
    "It does not predict financial loss and is not a universal measure of risk."
)


@dataclass(frozen=True)
class Snapshot:
    """What the engine knows about one incident at assessment time."""

    severities: tuple[str, ...]            # one per alert
    event_counts: tuple[int, ...]          # one per alert
    threshold: Optional[int]               # the detection threshold the alerts were raised with
    criticality: str                       # low | medium | high | critical
    criticality_source: str                # e.g. "the bundled lab" or "target 'shop-demo'"
    events_after_open: int = 0             # incident events newer than the incident, inside the window
    verified_response: Optional[str] = None                 # action of a verified, still applied response
    reverted_response: Optional[tuple[str, str]] = None     # (action, what reverted it)


@dataclass(frozen=True)
class Factor:
    key: str
    points: int
    value: Any
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {"key": self.key, "points": self.points, "value": self.value, "reason": self.reason}


@dataclass(frozen=True)
class Assessment:
    score: int
    level: str
    factors: tuple[Factor, ...]
    model_version: str
    explanation: str
    total: int = field(default=0)  # the sum before limiting to 0-100


def assess(snapshot: Snapshot, model: RiskModel) -> Assessment:
    f = model.factors
    factors: list[Factor] = []

    # 1. Severity.
    known = [s for s in snapshot.severities if s in SEVERITIES]
    if known:
        highest = max(known, key=SEVERITIES.index)
        factors.append(Factor("severity", f.severity.points[highest], highest, f"the highest alert severity is {highest}"))
    else:
        factors.append(Factor("severity", 0, None, "the incident has no alert with a known severity"))

    # 2. Event volume over the detection threshold.
    if snapshot.threshold is None:
        factors.append(Factor("volume", 0, None, "the detection threshold is not known, so event volume adds nothing"))
    else:
        over = sum(max(0, count - snapshot.threshold) for count in snapshot.event_counts)
        factors.append(Factor(
            "volume",
            min(f.volume.max_points, over * f.volume.points_per_event),
            over,
            f"{over} event(s) over the detection threshold of {snapshot.threshold} "
            f"({f.volume.points_per_event} points each, at most {f.volume.max_points})",
        ))

    # 3. Correlated alerts beyond the first.
    extra = max(0, len(snapshot.severities) - 1)
    factors.append(Factor(
        "correlated_alerts",
        min(f.correlated_alerts.max_points, extra * f.correlated_alerts.points_per_alert),
        extra,
        f"{extra} additional correlated alert(s) "
        f"({f.correlated_alerts.points_per_alert} points each, at most {f.correlated_alerts.max_points})",
    ))

    # 4. Asset criticality.
    criticality = snapshot.criticality if snapshot.criticality in f.asset_criticality.points else "medium"
    factors.append(Factor(
        "asset_criticality",
        f.asset_criticality.points[criticality],
        criticality,
        f"the asset criticality of {snapshot.criticality_source} is {criticality}",
    ))

    # 5. Ongoing activity: evidence that arrived after the incident was opened.
    window = f.ongoing_activity.window_minutes
    if snapshot.events_after_open > 0:
        factors.append(Factor(
            "ongoing_activity",
            f.ongoing_activity.points,
            snapshot.events_after_open,
            f"{snapshot.events_after_open} event(s) arrived after the incident was opened, "
            f"within the last {window} minutes, so the activity is ongoing",
        ))
    else:
        factors.append(Factor(
            "ongoing_activity", 0, 0,
            f"no event arrived after the incident was opened within the last {window} minutes",
        ))

    # 6. A verified response that is still applied.
    if snapshot.verified_response:
        factors.append(Factor(
            "verified_response",
            -f.verified_response.points,
            snapshot.verified_response,
            f"a response action ({snapshot.verified_response}) was verified as working",
        ))
    elif snapshot.reverted_response:
        action, trigger = snapshot.reverted_response
        factors.append(Factor(
            "verified_response",
            0,
            action,
            f"a response action ({action}) was verified as working, but it was reverted by {trigger}, "
            f"so it no longer lowers the score (it gave -{f.verified_response.points} while it was applied)",
        ))

    total = sum(factor.points for factor in factors)
    score = max(0, min(100, total))
    level = model.level_for(score)

    lines = [f"Risk score: {score} out of 100.", f"Level: {level}."]
    lines += [f"{factor.points:+d}: {factor.reason}." for factor in factors]
    if score != total:
        lines.append(f"The sum is {total}; the score is limited to the range 0-100.")
    lines.append(f"Risk model version {model.version}.")
    lines.append(DISCLAIMER)
    return Assessment(
        score=score, level=level, factors=tuple(factors), model_version=model.version,
        explanation="\n".join(lines), total=total,
    )
