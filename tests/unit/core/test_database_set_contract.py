import inspect
import re
import time
from pathlib import Path

import pytest

from api.core.database import UnifiedDatabase


def test_unified_database_set_signature_is_expire_only():
    params = inspect.signature(UnifiedDatabase.set).parameters
    assert list(params) == ["self", "key", "value", "expire", "durable", "expire_at"]
    assert "ex" not in params
    assert params["durable"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["expire_at"].kind is inspect.Parameter.KEYWORD_ONLY


def test_in_memory_mock_set_matches_real_signature():
    from tests.conftest import _InMemoryDb

    real = list(inspect.signature(UnifiedDatabase.set).parameters)
    mock = list(inspect.signature(_InMemoryDb.set).parameters)
    assert mock == real


@pytest.mark.asyncio
async def test_in_memory_mock_keeps_expiry_arguments_strict():
    from tests.conftest import _InMemoryDb

    store = _InMemoryDb()
    with pytest.raises(TypeError):
        await store.set("key", "value", ex=10)
    with pytest.raises(ValueError, match="relative expiry or absolute expiry"):
        await store.set("key", "value", expire=10, expire_at=time.time() + 60)
    assert "key" not in store.store


@pytest.mark.asyncio
@pytest.mark.parametrize("deadline", [True, float("nan"), float("inf"), 0, 1])
async def test_in_memory_mock_rejects_invalid_absolute_writes(deadline):
    from tests.conftest import _InMemoryDb

    store = _InMemoryDb()
    await store.set("key", "previous")
    assert await store.set("key", "invalid", expire_at=deadline) is False
    assert await store.get("key") == "previous"


def test_no_production_caller_passes_ex_to_db_set():
    api_dir = Path(__file__).resolve().parents[3] / "router/api"
    call_re = re.compile(r"await db\.set\((?P<body>.*?)\)\n", re.DOTALL)
    offenders: list[str] = []
    for path in api_dir.rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in call_re.finditer(text):
            if re.search(r"\bex=|\bttl_seconds=", m.group("body")):
                offenders.append(str(path.relative_to(api_dir)))
    assert offenders == []
