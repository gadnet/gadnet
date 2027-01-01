import re

from api.i18n import _

from ..core.exceptions import HTTPValidationError

SETUP_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{20,50}$")


def validate_setup_id(setup_id: str) -> str:
    if not setup_id:
        raise HTTPValidationError(detail=_("Missing setup ID"))

    if len(setup_id) < 20 or len(setup_id) > 50:
        raise HTTPValidationError(detail=_("Invalid setup ID length"))

    if not SETUP_ID_PATTERN.match(setup_id):
        raise HTTPValidationError(detail=_("Invalid setup ID format"))

    return setup_id
