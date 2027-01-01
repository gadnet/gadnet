from __future__ import annotations

from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from ..core.exceptions import HTTPConflictError

ModelT = TypeVar("ModelT", bound=BaseModel)


class PolicyUnreadableError(HTTPConflictError):

    def __init__(self) -> None:
        super().__init__(
            detail=(
                "Nie można odczytać zapisanych reguł dostępu. Nic nie zmieniono. / "
                "The saved access rules could not be read. Nothing was changed."
            )
        )


def split_rows(
    rows: Any, model: type[ModelT]
) -> tuple[list[ModelT], list[dict[str, Any]]]:
    if rows is None:
        return [], []
    if not isinstance(rows, list):
        raise PolicyUnreadableError
    good: list[ModelT] = []
    unknown: list[dict[str, Any]] = []
    for row in rows:
        try:
            good.append(model.model_validate(row))
        except ValidationError:
            if not isinstance(row, dict):
                raise PolicyUnreadableError from None
            unknown.append(row)
    return good, unknown


def keep_unknown_rules(
    saved: list[dict[str, Any]], unknown: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    targets = {(r.get("scope"), r.get("target") or "") for r in saved}
    ids = {r.get("rule_id") for r in saved}
    return saved + [
        r
        for r in unknown
        if (r.get("scope"), r.get("target") or "") not in targets
        and r.get("rule_id") not in ids
    ]


async def warn_unknown_entries(area: str, title: str, count: int) -> None:
    from ..infrastructure.notifications.dispatch import notify_admin_alert

    await notify_admin_alert(
        "service_health",
        event_key=f"policy-unreadable:{area}",
        title=title,
        body=(
            f"{count} saved entries come from another GADNET version and are not "
            "in force. The other rules still apply. Install the newer version "
            "again or set these rules once more."
            if count
            else "The saved rules could not be read. The rules applied last stay "
            "in force until this is repaired."
        ),
        severity="high",
        cooldown_seconds=24 * 3600,
        url=f"/admin/{area}",
    )
