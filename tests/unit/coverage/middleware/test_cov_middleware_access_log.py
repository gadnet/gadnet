from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.infrastructure.middleware import access_log as al


def _fake_logging(made: list[logging.Logger]):
    def get_logger(name):
        logger = logging.Logger(f"cov.{name}")  # noqa: LOG001
        made.append(logger)
        return logger

    return SimpleNamespace(
        getLogger=get_logger,
        INFO=logging.INFO,
        Formatter=logging.Formatter,
        StreamHandler=logging.StreamHandler,
        NullHandler=logging.NullHandler,
    )


@pytest.fixture
def fresh(monkeypatch):
    made: list[logging.Logger] = []
    monkeypatch.setattr(al, "_access_logger", None)
    monkeypatch.setattr(al, "logging", _fake_logging(made))
    yield made
    for logger in made:
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)


def test_logger_writes_to_ram_and_sd_paths(fresh, monkeypatch, tmp_path):
    monkeypatch.setattr(al, "Path", lambda p: tmp_path / Path(p).name)
    monkeypatch.setenv("GADNET_PERSISTENT_LOGS", "sd")
    monkeypatch.setenv("ZT_ENVIRONMENT", "development")
    logger = al._get_access_logger()
    assert logger.propagate is False
    kinds = sorted(type(h).__name__ for h in logger.handlers)
    assert kinds == ["SDCardFlushHandler", "StreamHandler"]
    assert al._get_access_logger() is logger
    logger.info("hello")
    for handler in logger.handlers:
        handler.flush()
    assert "hello" in (tmp_path / "gadnet" / "http_access.log").read_text()


def test_logger_falls_back_to_console_on_error(fresh, monkeypatch):
    class _Bad:
        def __init__(self, p):
            raise PermissionError("read-only")

    monkeypatch.setattr(al, "Path", _Bad)
    logger = al._get_access_logger()
    assert [type(h).__name__ for h in logger.handlers] == ["StreamHandler"]


def test_logger_rotating_fallback_without_sd_handler(fresh, monkeypatch, tmp_path):
    import builtins

    real_import = builtins.__import__

    def _imp(name, globals=None, locals=None, fromlist=(), level=0):
        if fromlist and "SDCardFlushHandler" in fromlist:
            raise ImportError("gone")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(al, "Path", lambda p: tmp_path / Path(p).name)
    monkeypatch.delenv("ZT_ENVIRONMENT", raising=False)
    monkeypatch.setattr(builtins, "__import__", _imp)
    logger = al._get_access_logger()
    assert [type(h).__name__ for h in logger.handlers] == ["RotatingFileHandler"]


@pytest.mark.parametrize("role", ["gadnet-worker", "gadnet-enforcer"])
def test_split_services_never_open_the_web_log(fresh, monkeypatch, tmp_path, role):
    monkeypatch.setattr(al, "Path", lambda p: tmp_path / Path(p).name)
    monkeypatch.setenv("GADNET_PROCESS_ROLE", role)
    logger = al._get_access_logger()
    assert [type(h).__name__ for h in logger.handlers] == ["NullHandler"]
    assert list(tmp_path.iterdir()) == []


def test_redaction_filter_on_args_and_message():
    flt = al.UvicornAccessRedactionFilter()
    rec = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        "x",
        1,
        '%s - "%s %s"',
        ("1.1.1.1", "GET", "/auth/enrol/SECRETTOKEN?co%64e=123&mode=setup"),
        None,
    )
    assert flt.filter(rec) is True
    assert rec.args[2] == "/auth/enrol/<redacted>?co%64e=<redacted>&mode=setup"
    rec2 = logging.LogRecord(
        "uvicorn.access", logging.INFO, "x", 1, "GET /x?access_token=abc", None, None
    )
    assert flt.filter(rec2) is True
    assert rec2.msg == "GET /x?access_token=<redacted>"


def test_query_redaction_preserves_unrelated_fields_and_masks_repeated_keys():
    target = "/ok?filter=recent&ToKen=first&token=second&refresh_token=third&sort=name"
    assert al.redact_query_secrets(target) == (
        "/ok?filter=recent&ToKen=<redacted>&token=<redacted>"
        "&refresh_token=<redacted>&sort=name"
    )


def test_redaction_filter_never_raises():
    class _Record:
        msg = "x"

        @property
        def args(self):
            raise RuntimeError("broken record")

    assert al.UvicornAccessRedactionFilter().filter(_Record()) is True


def test_preformatted_access_record_keeps_one_line():
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, "x", 1, 'GET "/example\nitem"', None, None
    )
    al.UvicornAccessRedactionFilter().filter(record)
    assert record.getMessage() == 'GET "/example%0Aitem"'


def test_install_redaction_is_idempotent(monkeypatch):
    target = logging.getLogger("uvicorn.access")
    before = list(target.filters)
    try:
        for f in [
            f for f in target.filters if isinstance(f, al.UvicornAccessRedactionFilter)
        ]:
            target.removeFilter(f)
        al.install_uvicorn_access_redaction()
        al.install_uvicorn_access_redaction()
        ours = [
            f for f in target.filters if isinstance(f, al.UvicornAccessRedactionFilter)
        ]
        assert len(ours) == 1
    finally:
        target.filters[:] = before


def test_redact_path_keeps_short_prefix():
    assert al._redact_path("/auth/enrol/abcdefghij/x") == "/auth/enrol/abcdef.../x"
    assert al._redact_path("/auth/enrol/abc") == "/auth/enrol/abc"
    assert al._redact_path("/other") == "/other"


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record):
        self.records.append(record)


def _client(monkeypatch):
    cap = _Capture()
    logger = logging.Logger("cov.access.capture")  # noqa: LOG001
    logger.addHandler(cap)
    monkeypatch.setattr(al, "_access_logger", logger)
    monkeypatch.setattr(al, "get_client_ip", lambda request: "10.0.0.4")
    app = FastAPI()

    @app.get("/ok")
    async def ok():
        return {"ok": True}

    @app.get("/missing")
    async def missing():
        from fastapi import HTTPException

        raise HTTPException(404)

    @app.get("/server")
    async def server():
        from fastapi.responses import JSONResponse

        return JSONResponse({}, status_code=503)

    @app.get("/boom")
    async def boom():
        raise RuntimeError("kaput")

    app.middleware("http")(al.AccessLogMiddleware())
    return TestClient(app, raise_server_exceptions=False), cap


def test_levels_follow_status(monkeypatch):
    client, cap = _client(monkeypatch)
    client.get("/ok?token=s3cret", headers={"user-agent": "U" * 300})
    client.get("/missing")
    client.get("/server")
    levels = [r.levelno for r in cap.records]
    assert levels == [logging.INFO, logging.WARNING, logging.ERROR]
    first = cap.records[0].getMessage()
    assert "token=<redacted>" in first and "s3cret" not in first
    assert ("U" * 197 + "...") in first


def test_access_log_masks_percent_encoded_query_name(monkeypatch):
    client, cap = _client(monkeypatch)
    response = client.get("/ok?%74oken=fixture-value&sort=name")
    assert response.status_code == 200
    line = cap.records[0].getMessage()
    assert "/ok?%74oken=<redacted>&sort=name" in line
    assert "fixture-value" not in line


def test_access_log_encodes_path_and_header_delimiters(monkeypatch):
    client, cap = _client(monkeypatch)
    response = client.get(
        "/example%22%3F%0Aitem",
        headers={"user-agent": 'Fixture "browser"'},
    )
    assert response.status_code == 404
    line = cap.records[0].getMessage()
    assert line.splitlines() == [line]
    assert '"GET /example%22%3F%0Aitem"' in line
    assert line.endswith('"Fixture %22browser%22"')


def test_exception_is_logged_and_reraised(monkeypatch):
    client, cap = _client(monkeypatch)
    resp = client.get("/boom")
    assert resp.status_code == 500
    msg = cap.records[-1].getMessage()
    assert cap.records[-1].levelno == logging.ERROR
    assert "ERROR:RuntimeError" in msg and '"GET /boom"' in msg
