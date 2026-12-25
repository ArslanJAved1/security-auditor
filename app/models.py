"""Database tables. Uploaded source is never stored, only redacted findings."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    name: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    file_count: Mapped[int] = mapped_column(default=0)
    resource_count: Mapped[int] = mapped_column(default=0)
    passed_checks: Mapped[int] = mapped_column(default=0)
    score: Mapped[int] = mapped_column(default=0)
    total_points: Mapped[int] = mapped_column(default=0)  # before the cap
    band: Mapped[str] = mapped_column(String(16), default="None")
    unknown_checks: Mapped[int] = mapped_column(default=0)
    note: Mapped[str | None] = mapped_column(Text)
    breakdown: Mapped[list] = mapped_column(JSON, default=list)
    file_errors: Mapped[list] = mapped_column(JSON, default=list)
    # Parts of the upload that were not checked, such as Terraform modules.
    warnings: Mapped[list] = mapped_column(JSON, default=list)
    skipped_files: Mapped[list] = mapped_column(JSON, default=list)

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    rule_id: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16))  # "fail" or "unknown"
    file: Mapped[str] = mapped_column(Text)
    resource: Mapped[str] = mapped_column(Text)
    line: Mapped[int | None]
    message: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)

    scan: Mapped[Scan] = relationship(back_populates="findings")


class AIReview(Base):
    """Advice on a scan. A table of its own, so older databases only gain a table."""

    __tablename__ = "ai_reviews"

    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    status: Mapped[str] = mapped_column(String(16))  # "done" or "unavailable"
    reason: Mapped[str | None] = mapped_column(Text)  # why it is unavailable
    model: Mapped[str | None] = mapped_column(String(100))
    left_out: Mapped[dict] = mapped_column(JSON, default=dict)
    suggestions: Mapped[list] = mapped_column(JSON, default=list)
    risks: Mapped[list] = mapped_column(JSON, default=list)
