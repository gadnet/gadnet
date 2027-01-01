from typing import Any
from unittest.mock import AsyncMock, MagicMock

from api.core.database import DatabasePipeline


def configure_pipeline_mock(database: Any) -> None:
    async def read_many(keys):
        return [await database.get(key) for key in keys]

    async def delete_many(keys):
        return [await database.delete(key) for key in keys]

    database.pipeline = MagicMock(side_effect=lambda: DatabasePipeline(database))
    database.mget = AsyncMock(side_effect=read_many)
    database.delete_many = AsyncMock(side_effect=delete_many)
