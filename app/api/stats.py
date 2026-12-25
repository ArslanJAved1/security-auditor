from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_session
from app.models import Finding, Scan
from app.rules import RULES
from app.rules.base import Severity
from app.schemas import Stats

router = APIRouter(prefix="/api/v1/stats", tags=["stats"])
TREND_LENGTH = 30


@router.get("", response_model=Stats)
def get_stats(session: Annotated[Session, Depends(get_session)]):
    """Totals across all scans, for the dashboard."""
    total, average, unknown = session.execute(
        select(func.count(), func.avg(Scan.score), func.sum(Scan.unknown_checks))
    ).one()
    failed = dict(
        session.execute(
            select(Finding.rule_id, func.count())
            .where(Finding.status == "fail")
            .group_by(Finding.rule_id)
        ).all()
    )
    latest = session.scalars(
        select(Scan).order_by(Scan.created_at.desc(), Scan.id).limit(TREND_LENGTH)
    ).all()
    return {
        "total_scans": total,
        "average_score": None if average is None else round(float(average), 1),
        "failed_findings": {
            severity.value: sum(failed.get(r.id, 0) for r in RULES if r.severity is severity)
            for severity in Severity
        },
        "unknown_checks": unknown or 0,
        "by_rule": [
            {"rule_id": r.id, "title": r.title, "severity": r.severity.value,
             "findings": failed.get(r.id, 0)}
            for r in RULES
        ],
        "trend": latest[::-1],
    }
