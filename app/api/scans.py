"""Scans and their findings."""

import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.ai.review import NOT_FINISHED, unavailable
from app.config import Settings
from app.core.logs import log_safely
from app.database import get_session
from app.errors import ApiError
from app.ingest.uploads import receive, unpack
from app.models import AIReview, Finding, Scan
from app.rules import RULES
from app.rules.base import Severity
from app.schemas import AIReviewOut, ErrorResponse, FindingList, ScanDetail, ScanList

logger = logging.getLogger(__name__)
router = APIRouter(
    prefix="/api/v1/scans",
    tags=["scans"],
    responses={422: {"model": ErrorResponse, "description": "The request is not valid"}},
)
NOT_FOUND = {404: {"model": ErrorResponse, "description": "No such scan"}}
REFUSED = {403: {"model": ErrorResponse, "description": "Sent by another website"}}
DbSession = Annotated[Session, Depends(get_session)]
Offset = Annotated[int, Query(ge=0, le=10**9)]
RuleId = Literal[tuple(rule.id for rule in RULES)]

UPLOAD_FORM = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["files"],
                    "properties": {
                        "files": {
                            "type": "array",
                            "items": {"type": "string", "format": "binary"},
                            "description": ".tf, .yaml, .yml, .json or .zip files",
                        },
                        "name": {"type": "string", "description": "A label for the scan"},
                        "ai_review": {
                            "type": "boolean", "default": False,
                            "description": "Send redacted settings to Anthropic for an AI "
                            "review. Refused unless the server has it turned on.",
                        },
                    },
                }
            }
        },
    }
}


def _find(session: Session, scan_id: str) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise ApiError(404, "scan_not_found", "There is no scan with this id.")
    return scan


def save_review(session: Session, scan_id: str, review: dict) -> None:
    row = session.get(AIReview, scan_id)
    if row is not None:  # None when the scan was deleted meanwhile
        for key, value in review.items():
            setattr(row, key, value)
        session.commit()


@router.post(
    "",
    status_code=201,
    response_model=ScanDetail,
    openapi_extra=UPLOAD_FORM,
    responses=REFUSED | {
        400: {"model": ErrorResponse, "description": "An unsafe or unreadable upload"},
        413: {"model": ErrorResponse, "description": "Too large, or too many files"},
        415: {"model": ErrorResponse, "description": "Not multipart/form-data"},
    },
)
async def create_scan(request: Request, response: Response):
    """Upload files and audit them.

    Files that cannot be read are listed in `file_errors` and the rest are
    scanned. If none can be read, nothing is saved. With `ai_review`, the answer
    waits up to a minute longer; read the review from `/{scan_id}/ai-review`.
    """
    settings: Settings = request.app.state.settings
    name, items, ask_ai = await receive(request, settings)
    if ask_ai and not settings.ai_review:
        raise ApiError(422, "ai_review_off", "The AI review is turned off on this server.")
    upload = await run_in_threadpool(unpack, name, items, settings)
    result = await request.app.state.scanner.scan(upload, for_ai=ask_ai)
    if not result["file_count"]:
        raise ApiError(
            422, "no_readable_files", "None of the files could be read.", result["file_errors"]
        )

    def save() -> tuple[ScanDetail, list[int]]:
        risk = result["risk"]
        with Session(request.app.state.engine) as session:
            scan = Scan(
                name=upload.name,
                skipped_files=upload.skipped,
                findings=[Finding(**finding) for finding in result["findings"]],
                **{key: risk[key] for key in (
                    "score", "total_points", "band", "breakdown", "unknown_checks", "note"
                )},
                **{key: result[key] for key in (
                    "file_count", "resource_count", "passed_checks", "warnings", "file_errors"
                )},
            )
            session.add(scan)
            session.flush()
            if ask_ai:  # replaced when the review is done
                session.add(AIReview(scan_id=scan.id, **unavailable(NOT_FINISHED)))
            session.commit()
            ids = [finding.id for finding in scan.findings] if ask_ai else []
            return ScanDetail.model_validate(scan), ids

    detail, ids = await run_in_threadpool(save)
    if ask_ai:
        await _review(request, detail.id, result, ids)
    response.headers["Location"] = f"/api/v1/scans/{detail.id}"
    return detail


async def _review(request: Request, scan_id: str, result: dict, ids: list[int]) -> None:
    """Adds a review to a saved scan. Nothing that happens here can undo the scan."""
    findings = [finding | {"id": id} for finding, id in zip(result["findings"], ids)]

    def save(review: dict) -> None:
        with Session(request.app.state.engine) as session:
            save_review(session, scan_id, review)

    try:
        review = await request.app.state.reviewer.review(result["ai"], findings)
        await run_in_threadpool(save, review)
    except Exception as exc:
        log_safely(logger, "Saving the AI review failed", exc)


@router.get("", response_model=ScanList)
def list_scans(
    session: DbSession, limit: Annotated[int, Query(ge=1, le=100)] = 20, offset: Offset = 0
):
    """The newest scans first."""
    query = select(Scan).order_by(Scan.created_at.desc(), Scan.id).limit(limit).offset(offset)
    total = session.scalar(select(func.count()).select_from(Scan))
    return {"total": total, "limit": limit, "offset": offset, "items": session.scalars(query).all()}


@router.get("/{scan_id}", response_model=ScanDetail, responses=NOT_FOUND)
def get_scan(scan_id: str, session: DbSession):
    return _find(session, scan_id)


@router.get("/{scan_id}/findings", response_model=FindingList, responses=NOT_FOUND)
def list_findings(
    scan_id: str,
    session: DbSession,
    severity: Annotated[list[Severity] | None, Query()] = None,
    rule: Annotated[list[RuleId] | None, Query(description="Rule ids, such as GR-01")] = None,
    status: Literal["fail", "unknown"] | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Offset = 0,
):
    """Repeat `severity` or `rule` to ask for several."""
    _find(session, scan_id)
    query = select(Finding).where(Finding.scan_id == scan_id)
    if severity:
        query = query.where(Finding.severity.in_([s.value for s in severity]))
    if rule:
        query = query.where(Finding.rule_id.in_(rule))
    if status:
        query = query.where(Finding.status == status)
    total = session.scalar(select(func.count()).select_from(query.subquery()))
    items = session.scalars(query.order_by(Finding.id).limit(limit).offset(offset)).all()
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/{scan_id}/ai-review", response_model=AIReviewOut | None, responses=NOT_FOUND)
def get_ai_review(scan_id: str, session: DbSession):
    """AI suggestions, not part of the score. `null` if none was asked for."""
    _find(session, scan_id)
    return session.get(AIReview, scan_id)


@router.delete("/{scan_id}", status_code=204, responses=NOT_FOUND | REFUSED)
def delete_scan(scan_id: str, session: DbSession) -> None:
    """Delete a scan and its findings."""
    session.delete(_find(session, scan_id))
    session.commit()
