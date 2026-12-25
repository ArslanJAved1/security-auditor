"""The risk score: 0 to 100, higher is worse."""

from dataclasses import dataclass

from app.rules.base import Severity

POINTS = {Severity.CRITICAL: 25, Severity.HIGH: 15, Severity.MEDIUM: 7, Severity.LOW: 2}
MAX_SCORE = 100
BANDS = ((75, "Critical"), (50, "High"), (25, "Medium"), (1, "Low"))


@dataclass(frozen=True)
class ScoreLine:
    severity: str
    findings: int
    points_each: int
    points: int


@dataclass(frozen=True)
class RiskScore:
    score: int
    band: str
    breakdown: tuple[ScoreLine, ...]
    total_points: int  # before the cap
    unknown_checks: int
    note: str | None  # what the score leaves out


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def score(
    failed: list[Severity], *, unknown: int = 0, not_followed: int = 0,
    unread: int = 0, resources: int = 1,
) -> RiskScore:
    """Unknown checks add no points, but a scan with gaps is never "None"."""
    lines = tuple(
        ScoreLine(s.value, failed.count(s), points, failed.count(s) * points)
        for s, points in POINTS.items()
    )
    total = sum(line.points for line in lines)
    value = min(total, MAX_SCORE)

    gaps = []
    if unknown:
        gaps.append(_count(unknown, "unknown check", "unknown checks"))
    if not_followed:
        gaps.append(_count(not_followed, "part not followed", "parts not followed"))
    if unread:
        gaps.append(_count(unread, "error", "errors"))
    if not resources:
        gaps.append("no resources found")
    note = f"Incomplete: {', '.join(gaps)}" if gaps else None

    band = next((name for floor, name in BANDS if value >= floor), None)
    if band is None:
        band = "Unknown" if gaps else "None"
    return RiskScore(value, band, lines, total, unknown, note)
