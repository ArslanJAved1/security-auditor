from fastapi import APIRouter

from app.rules import RULES
from app.schemas import RuleOut

router = APIRouter(prefix="/api/v1/rules", tags=["rules"])


@router.get("", response_model=list[RuleOut])
def list_rules():
    """The security baseline."""
    return RULES
