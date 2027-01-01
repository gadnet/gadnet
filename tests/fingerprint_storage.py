from copy import deepcopy
from unittest.mock import AsyncMock, MagicMock


def fingerprint_db(fallback_get=None, initial=None):
    store = deepcopy(initial or {})
    deleted = set()

    async def get(key, *args, **kwargs):
        if key in deleted:
            return None
        if key in store:
            return deepcopy(store[key])
        return await fallback_get(key) if fallback_get else None

    async def set_value(key, value, *args, **kwargs):
        store[key] = deepcopy(value)
        deleted.discard(key)
        return True

    async def delete(key):
        store.pop(key, None)
        deleted.add(key)
        return True

    database = MagicMock(
        store=store,
        get=AsyncMock(side_effect=get),
        set=AsyncMock(side_effect=set_value),
        delete=AsyncMock(side_effect=delete),
    )

    async def set_durable(key, value):
        return await database.set(key, value)

    async def replace_matching_confirmed(key, expected, value):
        from api.core.db_utils.bytes_json import sync_values_equal

        current = await database.get(key)
        if current is None or not sync_values_equal(current, expected):
            return False
        if await database.set(key, value) is not True:
            return False
        return await confirm_durable_value(key, value)

    database.replace_matching_confirmed = AsyncMock(
        side_effect=replace_matching_confirmed
    )

    async def delete_durable(key):
        return await database.delete(key)

    async def confirm_durable_value(key, value):
        return await database.get(key) == value

    async def absence_confirmed(key):
        return await database.get(key) is None

    database.absence_confirmed = AsyncMock(side_effect=absence_confirmed)
    database.confirm_durable_value = AsyncMock(side_effect=confirm_durable_value)
    database.set_durable = AsyncMock(side_effect=set_durable)
    database.delete_durable = AsyncMock(side_effect=delete_durable)
    return database
