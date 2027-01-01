import ast
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


@pytest.mark.parametrize(
    "names,expected",
    [
        ([], []),
        (["search"], ["Query Engine"]),
        (["ReJSON"], ["JSON support"]),
        (["timeseries"], ["Time Series"]),
        (["bf"], ["Probabilistic"]),
        (
            ["search", "ReJSON", "timeseries", "bf"],
            ["Query Engine", "JSON support", "Time Series", "Probabilistic"],
        ),
    ],
)
async def test_feature_probe_uses_info_and_reports_only_detected_modules(
    names, expected, caplog
):
    path = Path(__file__).resolve().parents[3] / "router/api/core/database.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    cls = next(
        x for x in tree.body if isinstance(x, ast.ClassDef) and x.name == "RedisBackend"
    )
    method = next(
        x
        for x in cls.body
        if isinstance(x, ast.AsyncFunctionDef)
        and x.name == "_configure_redis8_features"
    )
    shell = ast.ClassDef(
        name="Probe", bases=[], keywords=[], body=[method], decorator_list=[]
    )
    namespace = {"__name__": __name__, "get_module_logger": logging.getLogger}
    exec(  # noqa: S102
        compile(
            ast.fix_missing_locations(ast.Module(body=[shell], type_ignores=[])),
            str(path),
            "exec",
        ),
        namespace,
    )
    obj = namespace["Probe"]()
    obj.client = SimpleNamespace(
        info=AsyncMock(return_value={"modules": [{"name": x} for x in names]}),
        module_list=AsyncMock(
            side_effect=AssertionError("Privileged MODULE must not be requested")
        ),
    )
    with caplog.at_level(logging.INFO):
        await obj._configure_redis8_features()
    obj.client.info.assert_awaited_once_with("modules")
    obj.client.module_list.assert_not_awaited()
    text = caplog.text
    for label in ("Query Engine", "JSON support", "Time Series", "Probabilistic"):
        assert (label in text) == (label in expected)
