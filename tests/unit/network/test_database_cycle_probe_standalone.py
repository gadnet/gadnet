"""The temporary cycle probe restores live methods and never exports data."""

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SOURCE = (
    Path(__file__).resolve().parents[3]
    / "scripts/tools/measure_running_database_cycle.py"
)


class Files:
    def _read_decrypt_file_sync(self, _):
        return {"private-value": "do-not-export"}

    async def get(self, key):
        return await asyncio.to_thread(self._read_decrypt_file_sync, key)


class Database:
    def __init__(self, failure):
        self.file_backend = Files()
        self.redis_backend = SimpleNamespace()
        self.failure = failure

    async def _sync_redis_to_file(self):
        await self.file_backend.get("secret-key")

    async def perform_full_sync(self, direction):
        assert direction == "bidirectional"
        await self._sync_redis_to_file()
        if self.failure:
            raise RuntimeError("private-exception-message")
        return {
            "success": True,
            "keys_synced": 1,
            "conflicts_resolved": 0,
            "errors": [],
        }

    async def backup_to_file(self):
        await self.file_backend.get("another-secret-key")
        return True


@pytest.mark.parametrize("failure", [False, True])
def test_probe_restores_methods_on_success_and_failure(monkeypatch, tmp_path, failure):
    async def scenario():
        db = Database(failure)
        monkeypatch.setitem(
            sys.modules, "api.core.database", SimpleNamespace(_db_instance=db)
        )
        name = "_gadnet_database_cycle_probe"
        monkeypatch.delitem(sys.modules, name, raising=False)
        destination = tmp_path / "cycle.json"
        stat = tmp_path / "stat"
        stat.write_text("cpu 1 2 3 4 5 6 7 8 0 0\n")
        source = (
            SOURCE.read_text()
            .replace(
                "/run/gadnet-cycle-diag/results/cycle.json", destination.as_posix()
            )
            .replace("/proc/stat", stat.as_posix())
        )
        try:
            exec(  # noqa: S102
                compile(source, str(SOURCE), "exec"), {"__doc__": "probe"}
            )  # noqa: S102
            state = sys.modules[name]
            await state.task
            data = json.loads(destination.read_text())
            assert data["status"] == ("failed" if failure else "completed")
            assert data["methods_restored"] is True
            assert db.file_backend.__dict__ == {}
            assert "_sync_redis_to_file" not in db.__dict__
            assert data["metrics"]["sync:file._read_decrypt_file_sync"]["calls"] == 1
            text = destination.read_text()
            for secret in [
                "secret-key",
                "do-not-export",
                "private-value",
                "private-exception-message",
            ]:
                assert secret not in text
            if not failure:
                assert data["phases"][0]["result"]["success"] is True
                assert data["phases"][1]["result"] is True
        finally:
            sys.modules.pop(name, None)

    asyncio.run(scenario())
