from __future__ import annotations

import ssl
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.printing import ipp_proxy

def test_forward_target_legacy_ipps_is_encrypt_only():
    url, ctx = ipp_proxy._forward_target(printer_ip="192.168.30.7", protocol="ipps")
    assert url == "https://192.168.30.7:631/ipp/print"
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_NONE
    assert ctx.check_hostname is False


def test_forward_target_ipp_unsafe_is_plaintext():
    url, ctx = ipp_proxy._forward_target(
        printer_ip="192.168.30.7", protocol="ipp_unsafe"
    )
    assert url == "http://192.168.30.7:631/ipp/print"
    assert ctx is None


def test_forward_target_ipv6_is_bracketed():
    url, _ = ipp_proxy._forward_target(printer_ip="fd12::7", protocol="ipps")
    assert url == "https://[fd12::7]:631/ipp/print"
    url6, _ = ipp_proxy._forward_target(printer_ip="fd12::7", protocol="ipp_unsafe")
    assert url6 == "http://[fd12::7]:631/ipp/print"


def test_forward_target_ipps_applies_hybrid_pqc_tls_options():
    _, ctx = ipp_proxy._forward_target(printer_ip="192.168.30.7", protocol="ipps")
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.options & ssl.OP_NO_COMPRESSION
    assert ctx.options & ssl.OP_NO_TICKET


def test_forward_target_plaintext_has_no_tls_context():
    _, ctx = ipp_proxy._forward_target(printer_ip="192.168.30.7", protocol="ipp_unsafe")
    assert ctx is None


def test_verified_ipps_uses_configured_resource_and_checks_ip_san(monkeypatch):
    load_ca = MagicMock()
    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", load_ca)
    url, ctx = ipp_proxy._forward_target(
        printer_ip="192.168.30.7", protocol="ipps_verify", port=443, path="/print"
    )
    assert url == "https://192.168.30.7:443/print"
    assert ctx is not None
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.hostname_checks_common_name is False
    load_ca.assert_called_once_with(ipp_proxy._PRINTER_CA_PATH)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ipp_status,reply_id,expected", [(0, 1, True), (0x400, 1, False), (0, 2, False)]
)
async def test_forward_sends_print_job_and_checks_ipp_status(
    ipp_status, reply_id, expected
):
    response = MagicMock(status=200, content_type="application/ipp")
    response.content.iter_chunked.return_value.__aiter__.return_value = [
        b"\x01\x01"
        + ipp_status.to_bytes(2, "big")
        + reply_id.to_bytes(4, "big")
        + b"\x01\x03"
    ]
    session = MagicMock()
    session.__aenter__.return_value = session
    session.post.return_value.__aenter__.return_value = response
    network = SimpleNamespace(
        PRINTER_UPSTREAM_PROTOCOL="ipp_unsafe",
        PRINTER_FORWARD_TIMEOUT_SEC=5,
        PRINTER_UPSTREAM_PORT=631,
        PRINTER_UPSTREAM_PATH="/ipp/print",
    )
    with patch("aiohttp.ClientSession", return_value=session), patch.object(
        ipp_proxy, "get_config", return_value=SimpleNamespace(network=network)
    ):
        result = await ipp_proxy._forward(
            printer_ip="192.168.30.7", raw=b"%PDF-1.4", mime="application/pdf"
        )
    assert result.accepted is expected
    assert result.http_status == 200
    assert result.ipp_status == (ipp_status if reply_id == 1 else None)
    forwarded = session.post.call_args.kwargs
    assert forwarded["headers"]["Content-Type"] == "application/ipp"
    assert forwarded["allow_redirects"] is False
    assert b"document-format" in forwarded["data"]
    assert forwarded["data"].endswith(b"\x03%PDF-1.4")


def test_ipp_job_impressions_parsed():
    raw = b"\x01\x01stuff" b"job-impressions" + bytes([0x00, 0x04]) + bytes(
        [0x00, 0x00, 0x00, 0x05]
    )
    assert ipp_proxy._ipp_job_impressions(raw) == 5


def test_ipp_job_impressions_rejects_completed_variant():
    raw = b"job-impressions-completed" + bytes([0x00, 0x04, 0x00, 0x00, 0x00, 0x09])
    assert ipp_proxy._ipp_job_impressions(raw) is None


def test_extract_page_count_pdf_counts_pages():
    raw = b"%PDF-1.4\n/Type /Page\nx\n/Type /Page\ny\n/Type /Pages\n"
    assert ipp_proxy._extract_page_count(raw, "application/pdf") == 2


def test_extract_page_count_unknown_returns_none():
    assert ipp_proxy._extract_page_count(b"not a known format", "text/plain") is None


@pytest.mark.asyncio
async def test_real_owner_mac_reaches_quota_and_pdf_pages_counted(tmp_path):
    body = tmp_path / "job.ipp"
    body.write_bytes(b"%PDF-1.4\n/Type /Page\n/Type /Page\n/Type /Pages\n")

    reserve = AsyncMock(return_value=(True, None))
    fwd = AsyncMock(return_value=ipp_proxy._ForwardResult(True, 200, 11, 0))
    with (
        patch.object(ipp_proxy, "reserve_quota", reserve),
        patch.object(ipp_proxy, "_forward", fwd),
        patch.object(ipp_proxy, "_persist_job_metadata", AsyncMock()),
        patch.object(ipp_proxy, "release_quota", AsyncMock()),
        patch.object(ipp_proxy.audit_logger, "log_event", AsyncMock()),
        patch.object(ipp_proxy.CryptoUtils, "encrypt_data", return_value="ct"),
        patch.object(ipp_proxy, "_job_body_dir", lambda: tmp_path / "enc"),
        patch.object(
            ipp_proxy,
            "get_config",
            lambda: MagicMock(network=MagicMock(PRINTER_JOB_RETENTION_HOURS=72)),
        ),
    ):
        job = await ipp_proxy.handle_incoming_job(
            job_id="job-1",
            owner_mac="aa:bb:cc:dd:ee:01",
            owner_user_label=None,
            printer_mac="ff:ff:ff:ff:ff:ff",
            printer_ip="192.168.30.7",
            body_path=str(body),
            mime="application/pdf",
            original_filename="secret.pdf",
            page_count=None,
            redis_client=MagicMock(),
            accepting_jobs=True,
        )

    assert job.state == "completed"
    assert reserve.await_args.kwargs["mac"] == "aa:bb:cc:dd:ee:01"
    assert reserve.await_args.kwargs["pages_requested"] == 2


@pytest.mark.asyncio
async def test_quota_redis_unreachable_fails_closed(tmp_path):
    body = tmp_path / "job.ipp"
    body.write_bytes(b"hello")

    fwd = AsyncMock(return_value=ipp_proxy._ForwardResult(True, 200, 1, 0))
    with (
        patch.object(
            ipp_proxy,
            "reserve_quota",
            AsyncMock(return_value=(False, "redis_unreachable")),
        ),
        patch.object(ipp_proxy, "_forward", fwd),
        patch.object(ipp_proxy, "_persist_job_metadata", AsyncMock()),
        patch.object(ipp_proxy.audit_logger, "log_event", AsyncMock()),
        patch.object(
            ipp_proxy,
            "get_config",
            lambda: MagicMock(network=MagicMock(PRINTER_JOB_RETENTION_HOURS=72)),
        ),
    ):
        job = await ipp_proxy.handle_incoming_job(
            job_id="job-2",
            owner_mac="aa:bb:cc:dd:ee:01",
            owner_user_label=None,
            printer_mac="ff:ff:ff:ff:ff:ff",
            printer_ip="192.168.30.7",
            body_path=str(body),
            mime="application/octet-stream",
            original_filename=None,
            page_count=1,
            redis_client=MagicMock(),
            accepting_jobs=True,
        )

    assert job.state == "failed"
    assert job.failure_reason == "quota_check_failed"
    fwd.assert_not_awaited()


async def _run_job_with_forward(tmp_path, forward):
    body = tmp_path / "job.ipp"
    body.write_bytes(b"hello")
    with (
        patch.object(ipp_proxy, "reserve_quota", AsyncMock(return_value=(True, None))),
        patch.object(ipp_proxy, "_forward", forward),
        patch.object(ipp_proxy, "_persist_job_metadata", AsyncMock()),
        patch.object(ipp_proxy, "release_quota", AsyncMock()),
        patch.object(ipp_proxy.audit_logger, "log_event", AsyncMock()),
        patch.object(ipp_proxy.CryptoUtils, "encrypt_data", return_value="ct"),
        patch.object(ipp_proxy, "_job_body_dir", lambda: tmp_path / "enc"),
        patch.object(
            ipp_proxy,
            "get_config",
            lambda: MagicMock(network=MagicMock(PRINTER_JOB_RETENTION_HOURS=72)),
        ),
    ):
        return await ipp_proxy.handle_incoming_job(
            job_id="job-3",
            owner_mac="aa:bb:cc:dd:ee:01",
            owner_user_label=None,
            printer_mac="ff:ff:ff:ff:ff:ff",
            printer_ip="192.168.30.7",
            body_path=str(body),
            mime="application/octet-stream",
            original_filename=None,
            page_count=1,
            redis_client=MagicMock(),
            accepting_jobs=True,
        )


@pytest.mark.asyncio
async def test_job_is_counted_in_flight_while_forwarding(tmp_path):
    seen: dict[str, object] = {}

    async def forward(**_kwargs):
        seen["count"] = await ipp_proxy.in_flight_count()
        seen["drained"] = await ipp_proxy.drain_in_flight_jobs(
            timeout=0.01, reason="test"
        )
        return ipp_proxy._ForwardResult(True, 200, 1, 0)

    with patch.object(ipp_proxy.audit_logger, "log_event", AsyncMock()):
        job = await _run_job_with_forward(tmp_path, forward)

    assert job.state == "completed"
    assert seen == {"count": 1, "drained": False}
    assert await ipp_proxy.in_flight_count() == 0


@pytest.mark.asyncio
async def test_in_flight_counter_released_when_forward_raises(tmp_path):
    with pytest.raises(RuntimeError):
        await _run_job_with_forward(
            tmp_path, AsyncMock(side_effect=RuntimeError("printer gone"))
        )
    assert await ipp_proxy.in_flight_count() == 0


@pytest.mark.asyncio
async def test_job_records_ipp_error_returned_inside_http_ok(tmp_path):
    with patch.object(ipp_proxy.audit_logger, "log_event", AsyncMock()):
        job = await _run_job_with_forward(
            tmp_path,
            AsyncMock(return_value=ipp_proxy._ForwardResult(False, 200, 1, 0x0400)),
        )
    assert job.state == "failed"
    assert job.failure_reason == "forward_ipp_status:0x0400"
    assert job.to_redis_dict()["upstream_ipp_status"] == "1024"
