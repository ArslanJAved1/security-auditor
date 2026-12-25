import logging

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import VERSION
from app.database import get_session
from app.errors import ApiError
from app.schemas import ErrorResponse, HealthResponse

router = APIRouter(tags=["health"])
logger = logging.getLogger(__name__)


@router.get(
    "/health",
    response_model=HealthResponse,
    responses={503: {"model": ErrorResponse}},
)
def health(session: Session = Depends(get_session)):
    try:
        session.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        logger.error("Health check failed", exc_info=exc)
        raise ApiError(
            503, "database_unavailable", "The database is not reachable."
        ) from exc
    return HealthResponse(status="ok", database="ok", version=VERSION)
