"""Public API shapes."""

from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

# SQLite returns times without a zone. They are stored in UTC.
UtcTime = Annotated[
    datetime,
    AfterValidator(lambda t: t if t.tzinfo else t.replace(tzinfo=timezone.utc)),
]
Band = Literal["None", "Low", "Medium", "High", "Critical", "Unknown"]


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: list[Any] = []


class ErrorResponse(BaseModel):
    error: ErrorDetail


class HealthResponse(BaseModel):
    status: str
    database: str
    version: str


class _FromRow(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class FileIssue(_FromRow):
    code: str
    file: str
    line: int | None
    message: str


class ScoreLine(_FromRow):
    severity: str
    findings: int
    points_each: int
    points: int


class ScanSummary(_FromRow):
    id: str
    name: str
    created_at: UtcTime
    file_count: int = Field(description="Files that were read")
    resource_count: int
    score: int = Field(ge=0, le=100, description="0 to 100; higher is worse")
    band: Band = Field(description='"Unknown" is a score of 0 with something left unchecked')
    unknown_checks: int = Field(description="Checks that could not be decided; they add no points")
    note: str | None = Field(description="What the score leaves out")


class ScanDetail(ScanSummary):
    total_points: int = Field(description="Points before the cap of 100")
    passed_checks: int
    breakdown: list[ScoreLine]
    warnings: list[FileIssue] = Field(description="Parts that were not checked")
    file_errors: list[FileIssue]
    skipped_files: list[str] = Field(description="Files in a zip that are not a type we scan")


class ScanList(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ScanSummary]


class FindingOut(_FromRow):
    id: int
    rule_id: str
    title: str
    severity: str
    status: Literal["fail", "unknown"]
    file: str
    line: int | None
    resource: str
    message: str
    evidence: str
    remediation: str


class FindingList(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[FindingOut]


class RuleOut(_FromRow):
    id: str
    title: str
    severity: str
    rationale: str
    remediation: str


class TrendPoint(_FromRow):
    id: str
    name: str
    created_at: UtcTime
    score: int
    band: Band


class RuleCount(BaseModel):
    rule_id: str
    title: str
    severity: str
    findings: int


class Stats(BaseModel):
    total_scans: int
    average_score: float | None
    failed_findings: dict[str, int] = Field(description="Failures in all scans, by severity")
    unknown_checks: int
    by_rule: list[RuleCount]
    trend: list[TrendPoint] = Field(description="The latest 30 scans, oldest first")
