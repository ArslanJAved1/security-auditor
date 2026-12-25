from fastapi import APIRouter, Request

from app.schemas import AIAvailability

router = APIRouter(prefix="/api/v1/ai-review", tags=["ai review"])


@router.get("", response_model=AIAvailability)
def get_availability(request: Request):
    """Whether this server offers the AI review. It is off by default."""
    return {"available": request.app.state.settings.ai_review}
