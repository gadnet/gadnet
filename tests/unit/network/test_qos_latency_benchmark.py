import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from scripts.tools import benchmark_qos_latency as benchmark
from scripts.tools.benchmark_qos_latency import summarize_latency


def test_missing_echoes_are_reported_as_loss():
    result = summarize_latency(5, [1.0, 2.0, 3.0])
    assert result["lost"] == 2
    assert result["loss_percent"] == 40
    assert result["median_ms"] == 2
    assert result["p95_ms"] == 3


def test_no_replies_are_not_a_zero_latency_success():
    result = summarize_latency(5, [])
    assert result["loss_percent"] == 100
    assert result["median_ms"] is None
    assert result["p95_ms"] is None


@pytest.mark.parametrize(
    "sent,samples",
    [(0, [1]), (-1, []), (1, [-1]), (1, [float("nan")]), (1, [float("inf")])],
)
def test_invalid_observations_are_rejected(sent, samples):
    with pytest.raises(ValueError):
        summarize_latency(sent, samples)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["client_error", "json_error", "no_bytes"])
async def test_failed_transfer_never_produces_a_loaded_latency_result(
    monkeypatch, failure
):
    transfer = {"end": {"sum_received": {"bytes": 1000, "bits_per_second": 1000}}}
    if failure == "json_error":
        transfer["error"] = "transfer rejected"
    elif failure == "no_bytes":
        transfer["end"]["sum_received"]["bytes"] = 0
    server = SimpleNamespace(communicate=Mock(return_value=("", "")), returncode=0)
    client = SimpleNamespace(
        communicate=Mock(return_value=(json.dumps(transfer), "")),
        returncode=1 if failure == "client_error" else 0,
    )
    monkeypatch.setattr(benchmark, "_start", Mock(side_effect=[server, client]))
    monkeypatch.setattr(benchmark.asyncio, "sleep", AsyncMock())
    monkeypatch.setattr(
        benchmark, "_latency", lambda duration: summarize_latency(1, [0.1])
    )
    stop = Mock()
    monkeypatch.setattr(benchmark, "_stop", stop)
    with pytest.raises(RuntimeError):
        await benchmark._loaded_case("upload", 6)
    assert stop.call_count == 2
    assert stop.call_args_list[0].args == (client,)
    assert stop.call_args_list[1].args == (server,)


@pytest.mark.asyncio
async def test_server_is_stopped_when_client_cannot_start(monkeypatch):
    server = object()
    monkeypatch.setattr(
        benchmark, "_start", Mock(side_effect=[server, OSError("client unavailable")])
    )
    monkeypatch.setattr(benchmark.asyncio, "sleep", AsyncMock())
    stop = Mock()
    monkeypatch.setattr(benchmark, "_stop", stop)
    with pytest.raises(OSError):
        await benchmark._loaded_case("upload", 6)
    stop.assert_called_once_with(server)
