#!/usr/bin/env python3

import asyncio
import json
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from importlib import import_module
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call, patch
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from api.admin.routes import voice
from api.admin.voice import maintenance, presence, runtime
from api.admin.voice.compute import spawn_voice_child
from api.admin.voice.engine import VoiceEngine
from api.auth.models import User


@pytest.fixture(autouse=True)
def isolated_history(monkeypatch):
    from api.admin.voice.history import VoiceHistoryStore

    store = VoiceHistoryStore()
    monkeypatch.setattr(store, "record", AsyncMock(return_value="test"))
    monkeypatch.setattr(voice, "voice_history", store)


@pytest.fixture
def fresh_directory_cache(monkeypatch):
    module = import_module("api.cache.advanced_cache")
    monkeypatch.setattr(module, "advanced_cache", module.AdvancedCache())


@pytest.mark.parametrize(
    ("language", "prompt", "sentence"),
    [
        ("pl", "Przetestuj Pipera", "To jest próba głosu."),
        ("en", "Test Piper", "This is a voice test."),
    ],
)
async def test_piper_health_probes_current_default_without_enabling_playback(
    monkeypatch, tmp_path, language, prompt, sentence
):
    from api.admin.voice import assistant_session, service, tts
    from api.core.config import SYSTEM_CONFIG

    binary = tmp_path / "piper"
    synthesize = MagicMock(return_value=b"sample")
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setitem(SYSTEM_CONFIG, "VOICE_ASSISTANT_VOICE_FEEDBACK", False)
    monkeypatch.setattr(tts.piper_tts, "_binary_path", binary)
    monkeypatch.setattr(tts.piper_tts, "synthesize_wav", synthesize)
    model = None
    monkeypatch.setattr(tts.piper_tts, "get_voice_path", lambda **kwargs: model)

    async def probe():
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            Request({"type": "http", "headers": []}),
            SimpleNamespace(username="admin"),
        )

    def data(result):
        return result["details"]["results"][0]["data"]

    assert data(await probe())["status"] == "missing_runtime"
    binary.touch()
    executable = False
    monkeypatch.setattr(
        tts,
        "os",
        SimpleNamespace(X_OK=1, access=lambda path, mode: executable),
    )
    assert data(await probe())["status"] == "runtime_not_executable"
    executable = True
    assert data(await probe())["status"] == "missing_model"
    model = tmp_path / "model"
    async with service.command_lock:
        assert data(await probe())["status"] == "busy"
    async with service.speech_lock:
        assert data(await probe())["status"] == "busy"
    with tts.voice_compute:
        assert data(await probe())["status"] == "busy"
    synthesize.assert_not_called()
    successful = await probe()
    assert successful["success"]
    assert data(successful) == {
        "status": "ok",
        "voice_language": language,
        "voice_feedback": False,
    }
    assert "audio_base64" not in successful
    assert not successful.get("confirmation_token")
    synthesize.assert_called_once_with(sentence, language=language)
    synthesize.return_value = b""
    assert data(await probe())["status"] == "failed"
    assert SYSTEM_CONFIG.get("VOICE_ASSISTANT_VOICE_FEEDBACK") is False


def test_native_runtime_has_no_tcp_listener_or_inherited_tool_flags(monkeypatch):
    monkeypatch.setenv("LLAMA_ARG_HOST", "0.0.0.0")
    monkeypatch.setenv("LLAMA_ARG_TOOLS", "all")
    process = MagicMock()
    process.poll.return_value = None
    process.pid = 4242
    setpriority = MagicMock()
    monkeypatch.setattr(runtime.os, "getpriority", lambda *_: 0)
    monkeypatch.setattr(runtime.os, "setpriority", setpriority)
    server = runtime.NativeVoiceRuntime(Path("/data/models/model.gguf"))

    def start(command, **kwargs):
        host = Path(command[command.index("--host") + 1])
        assert host.suffix == ".sock"
        assert host.parent.stat().st_mode & 0o777 == 0o700
        host.touch()
        assert "LLAMA_ARG_HOST" not in kwargs["env"]
        assert "LLAMA_ARG_TOOLS" not in kwargs["env"]
        assert command[command.index("--threads") + 1] == "3"
        assert command[command.index("--threads-batch") + 1] == "3"
        assert kwargs["env"]["OPENBLAS_NUM_THREADS"] == "3"
        assert "--no-agent" in command and "--no-ui-mcp-proxy" in command
        assert "--no-webui" in command and "--cache-prompt" in command
        assert command[command.index("--cache-ram") + 1] == "192"
        assert "--kv-unified" in command and "--cache-idle-slots" in command
        assert "--slot-save-path" not in command
        assert command[command.index("--reasoning") + 1] == "off"
        assert command[command.index("--reasoning-budget") + 1] == "0"
        assert kwargs["stdin"] == subprocess.DEVNULL
        return process

    with (
        patch.object(runtime.subprocess, "Popen", side_effect=start) as spawn,
        patch.object(server, "_request", return_value={"status": "ok"}),
    ):
        try:
            server.start()
            socket_path = server.socket_path
            assert socket_path.stat().st_mode & 0o777 == 0o600
            server.start()
            assert spawn.call_count == 1
        finally:
            server.close()
    if runtime.sys.platform == "linux":
        setpriority.assert_called_once_with(runtime.os.PRIO_PROCESS, 4242, 10)
    process.terminate.assert_called_once()
    process.wait.assert_called_once_with(timeout=5)
    assert not socket_path.parent.exists()


def test_failed_startup_cleans_private_socket_directory():
    process = MagicMock()
    process.poll.return_value = 1
    server = runtime.NativeVoiceRuntime(Path("/data/models/model.gguf"))
    with patch.object(runtime.subprocess, "Popen", return_value=process):
        with pytest.raises(RuntimeError, match="startup"):
            server.start()
    assert server.process is None
    assert server.directory is None
    assert server.socket_path is None


def test_runtime_kills_child_that_ignores_termination():
    process = MagicMock()
    process.poll.return_value = None
    process.wait.side_effect = [subprocess.TimeoutExpired("llama-server", 5), 0]
    server = runtime.NativeVoiceRuntime(Path("/data/models/model.gguf"))
    server.process = process
    server.close()
    process.kill.assert_called_once()
    assert server.process is None


def test_oversized_runtime_response_is_rejected_and_connection_closed():
    server = runtime.NativeVoiceRuntime(Path("/data/models/model.gguf"))
    server.socket_path = Path("/private/inference.sock")
    connection = MagicMock()
    connection.getresponse.return_value.status = 200
    connection.getresponse.return_value.read.return_value = b"x" * (
        runtime.MAX_RESPONSE_BYTES + 1
    )
    with patch.object(runtime, "UnixHTTPConnection", return_value=connection):
        with pytest.raises(RuntimeError, match="response"):
            server._request("/health")
    connection.close.assert_called_once()


def test_inference_timeout_stops_child_even_when_model_is_kept_in_memory():
    server = runtime.NativeVoiceRuntime(Path("/data/models/model.gguf"))
    process = MagicMock()
    process.poll.return_value = None
    server.process = process
    with (
        patch.object(server, "start"),
        patch.object(server, "_request", side_effect=TimeoutError("private detail")),
    ):
        with pytest.raises(TimeoutError):
            server.create_chat_completion(messages=[])
    process.terminate.assert_called_once()
    assert server.process is None


def test_chat_requests_reuse_prompt_cache_without_enabling_streaming():
    server = runtime.NativeVoiceRuntime(Path("/data/models/model.gguf"))
    with (
        patch.object(server, "start"),
        patch.object(server, "_request", return_value={}) as request,
    ):
        server.create_chat_completion(messages=[], cache_prompt=False, stream=True)
    assert request.call_args.args[1]["cache_prompt"] is True
    assert request.call_args.args[1]["stream"] is False


def test_warmup_caches_short_read_prompt_with_a_single_token():
    engine = VoiceEngine()
    server = runtime.NativeVoiceRuntime(Path("model.gguf"))
    engine._llm = server
    server.process = MagicMock()
    server.process.poll.return_value = None
    with patch.object(server, "create_chat_completion") as request:
        engine.warm_planner(Event())
        engine.warm_planner(Event())
    request.assert_called_once()
    assert request.call_args.kwargs["max_tokens"] == 1
    from api.admin.voice.intent import device_read_messages

    assert (
        request.call_args.kwargs["messages"][:-1]
        == device_read_messages("An actual request")[:-1]
    )
    assert engine.is_planner_warm()
    server.close()
    assert not engine.is_planner_warm()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux parent death signal")
def test_voice_child_outlives_transient_inference_thread(tmp_path):
    launcher = Path(runtime.__file__).with_name("child_launcher.py")
    command = [
        sys.executable,
        str(launcher),
        str(runtime.os.getpid()),
        str(tmp_path / "voice.lock"),
        sys.executable,
        "-c",
        "print('ready', flush=True); print(input())",
    ]
    process = None
    try:
        with ThreadPoolExecutor() as inference_thread:
            process = inference_thread.submit(
                spawn_voice_child,
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            ).result()
            assert process.stdout.readline() == b"ready\n"
        output, _ = process.communicate(b"still alive\n", timeout=5)
        assert process.returncode == 0
        assert output == b"still alive\n"
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.communicate(timeout=5)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt",
    [
        "Sprawdź status sieci",
        "sparwdz status sieci",
        "Czy możesz sprawdzić status mojej sieci?",
        "Sprawdź, czy mam połączenie z internetem.",
        "Czy mam dostęp do internetu?",
        "Czy mój internet działa?",
        "Is my internet connection up?",
        "Check whether our network is online",
        "Check network status",
    ],
)
async def test_status_replies_while_the_model_is_warming(prompt, monkeypatch):
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice.piper_tts, "synthesize_base64", MagicMock())
    monkeypatch.setattr(
        "api.admin.pwa.get_panel_or_placeholder",
        AsyncMock(
            side_effect=lambda name: (
                {
                    "status": "online",
                    "_stale": False,
                    "dns_ok": True,
                    "https_ok": True,
                    "_age_seconds": 5,
                }
                if name == "internet_connectivity"
                else "online"
            ),
        ),
    )
    monkeypatch.setattr(
        "api.admin.pwa.get_device_stats_panel",
        AsyncMock(
            return_value={"online_devices": 4, "total_devices": 9},
        ),
    )
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    payload = voice.AssistantRequest(prompt=prompt, conversation_id=uuid4())
    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            payload, request, SimpleNamespace(username="admin")
        )
    assert result["success"] is True
    assert "DNS: OK · HTTPS: OK" in result["message"]
    assert "Brama WAN: odpowiada" in result["message"]
    assert "Urządzenia w sieci online: 4 z 9" in result["message"]
    assert result["voice_feedback"] is True
    assert result["speech_pending"] is True
    assert result["speech_language"] == "pl"
    assert not result.get("audio_base64")
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()
    voice.piper_tts.synthesize_base64.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "language", "expected", "source"),
    [
        ("Jak się chronić przed phishingiem?", "pl", "Phishing polega", "CERT Polska"),
        ("What is ransomware?", "en", "Ransomware can", "CISA StopRansomware Guide"),
        (
            "Co to jest WPA3?",
            "pl",
            "WPA3-Personal używa SAE",
            "hostapd reference configuration",
        ),
        ("Jak działa DNS?", "pl", "DNS pomaga", "IETF RFC 1034"),
        (
            "Jaka jest różnica między NAT-em a zaporą?",
            "pl",
            "NAT zmienia adresy",
            "IETF RFC 3022",
        ),
        (
            "What's the difference between NAT and a firewall?",
            "en",
            "NAT translates IP addresses",
            "IETF RFC 3022",
        ),
        (
            "Does IPv6 need a firewall?",
            "en",
            "A global IPv6 address",
            "IETF RFC 6092",
        ),
        (
            "Should I disable UPnP?",
            "en",
            "UPnP IGD lets",
            "OCF UPnP Internet Gateway Device v2",
        ),
        ("Czym różni się DoT od DoQ?", "pl", "DoT przesyła", "IETF RFC 7858"),
        ("Czym różnią się DoH, DoT i DoQ?", "pl", "DoH przesyła", "IETF RFC 8484"),
        (
            "Why should I install security updates?",
            "en",
            "Patch management includes",
            "NIST SP 800-40 Rev. 4",
        ),
        ("Co zrobić z podejrzaną wiadomością?", "pl", "Phishing polega", "CERT Polska"),
        (
            "Co zrobić z nieoczekiwaną prośbą MFA?",
            "pl",
            "Seria nieoczekiwanych próśb",
            "CISA Implementing Phishing-Resistant MFA",
        ),
        (
            "How do I respond to unexpected MFA prompts?",
            "en",
            "Repeated unexpected sign-in approvals",
            "CISA Implementing Phishing-Resistant MFA",
        ),
        (
            "Co robić, gdy podejrzewam włamanie?",
            "pl",
            "Zapisz czas i objawy",
            "NIST SP 800-61 Rev. 3",
        ),
        (
            "How do I respond to a suspected compromise?",
            "en",
            "Record the time",
            "NIST SP 800-61 Rev. 3",
        ),
        (
            "Czy nieudane logowanie oznacza włamanie?",
            "pl",
            "Nieudana próba oznacza odrzucenie logowania",
            "Microsoft Support: Reviewing sign-in activity",
        ),
        (
            "What should I do if I entered my password on a phishing site?",
            "en",
            "Use a trusted device",
            "CERT Polska: Phishing targeting email accounts",
        ),
        (
            "Co zrobić, jeśli podałem hasło na fałszywej stronie?",
            "pl",
            "Z zaufanego urządzenia",
            "CERT Polska: Phishing targeting email accounts",
        ),
        (
            "How do I verify a security alert?",
            "en",
            "Record the time, device and reason",
            "NIST SP 800-61 Rev. 3: Adverse event analysis",
        ),
        (
            "Jak sprawdzić, czy router został przejęty?",
            "pl",
            "Sprawdź z zaufanego urządzenia",
            "NSA: Compromised Personal Network Indicators and Mitigations",
        ),
        (
            "Jak zadbać o cyberbezpieczeństwo?",
            "pl",
            "Zacznij od automatycznych aktualizacji",
            "CISA Secure Our World",
        ),
        (
            "Co to jest łańcuch zaufania?",
            "pl",
            "Łańcuch certyfikatów łączy",
            "IETF RFC 5280",
        ),
        (
            "What is a certificate name mismatch?",
            "en",
            "A certificate name mismatch",
            "IETF RFC 9525",
        ),
        ("VLAN?", "pl", "VLAN wydziela logiczną sieć", "IEEE 802.1Q-2022"),
        (
            "How do TCP and UDP differ?",
            "en",
            "TCP gives an application",
            "IETF RFC 9293",
        ),
    ],
)
async def test_knowledge_reply_bypasses_the_busy_model(
    prompt, language, expected, source, monkeypatch
):
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    assert result["message"].startswith(expected)
    assert result["details"]["sources"][0]["label"] == source
    from api.admin.voice.tts import MAX_TTS_LENGTH

    if len(result["message"]) <= MAX_TTS_LENGTH:
        assert result["speech_text"] == result["message"]
    else:
        assert len(result["speech_text"]) <= MAX_TTS_LENGTH
        paragraphs = result["message"].split("\n\n")
        for paragraph in paragraphs:
            assert " ".join(paragraph.split()[:3]) in result["speech_text"]
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "scopes"),
    [
        ("Ile danych zużył sam ruter w ostatniej dobie?", [(True, 24, None)]),
        ("Show household internet traffic over the last 72 hours", [(False, 72, None)]),
        ("Pokaż ruch lokalny urządzeń z ostatniej doby", [(False, 24, "local")]),
        (
            "Show router local traffic over the last 24 hours; show traffic to the router over the last 72 hours",
            [(True, 24, "local"), (False, 72, "router")],
        ),
    ],
)
async def test_traffic_period_and_scope_reach_the_reader_under_busy_model(
    monkeypatch, prompt, scopes
):
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    read = AsyncMock(
        side_effect=[
            ExecutionResult(
                action="get_router_traffic" if router else "get_traffic_summary",
                success=True,
                message="Measured traffic",
                speech_text="Measured traffic",
            )
            for router, _, _ in scopes
        ]
    )
    monkeypatch.setattr(status_reads, "traffic_snapshot", read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    assert [entry.kwargs for entry in read.await_args_list] == [
        {"router": router, "hours": hours, "traffic_class": traffic_class}
        for router, hours, traffic_class in scopes
    ]
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "prompt"),
    [
        ("pl", "Czy mTLS jest włączone?"),
        ("en", "Is mTLS enabled?"),
    ],
)
@pytest.mark.parametrize(
    "mode", [ssl.CERT_NONE, ssl.CERT_OPTIONAL, ssl.CERT_REQUIRED, None]
)
async def test_mtls_status_uses_current_server_tls_context(
    monkeypatch, language, prompt, mode
):
    from api.admin.voice import assistant_session
    from api.certificates import mtls_mode

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    initial_decision = MagicMock(
        return_value=mtls_mode.MtlsDecision(True, "override:on")
    )
    monkeypatch.setattr(mtls_mode, "decision", initial_decision)
    scope = {
        "type": "http",
        "headers": [
            (b"authorization", b"Bearer test"),
            (b"x-forwarded-proto", b"https"),
            (b"x-client-cert", b"untrusted"),
        ],
    }
    if mode is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.verify_mode = mode
        connection = context.wrap_bio(
            ssl.MemoryBIO(), ssl.MemoryBIO(), server_side=True
        )
        scope["transport"] = SimpleNamespace(
            get_extra_info=lambda key: connection if key == "ssl_object" else None
        )

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            Request(scope),
            SimpleNamespace(username="admin"),
        )

    assert result["success"] is (mode is not None)
    assert not result.get("confirmation_token")
    assert result["details"]["results"][0]["data"] == {
        "mode": mode.name if mode is not None else None,
        "client_certificate_requested": (
            mode != ssl.CERT_NONE if mode is not None else None
        ),
        "client_certificate_required": (
            mode == ssl.CERT_REQUIRED if mode is not None else None
        ),
        "basis": "request_tls_context" if mode is not None else None,
    }
    assert "untrusted" not in repr(result)
    initial_decision.assert_not_called()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.asyncio
async def test_client_tls_query_uses_the_current_transport_in_the_fast_path(
    monkeypatch,
):
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    connection = SimpleNamespace(
        group=lambda: "x25519mlkem768",
        version=lambda: "TLSv1.3",
        cipher=lambda: ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        session=SimpleNamespace(id=b"private"),
    )
    scope = {
        "type": "http",
        "headers": [(b"authorization", b"Bearer test"), (b"x-tls-group", b"untrusted")],
        "transport": SimpleNamespace(
            get_extra_info=lambda key: connection if key == "ssl_object" else None
        ),
    }
    payload = voice.AssistantRequest(
        prompt="Czy moje połączenie TLS używa PQC?", conversation_id=uuid4()
    )
    user = SimpleNamespace(username="admin")
    async with voice._voice_job:
        result = await voice.plan_assistant_action(payload, Request(scope), user)
        scope.pop("transport")
        unavailable = await voice.plan_assistant_action(payload, Request(scope), user)

    assert result["success"]
    assert result["details"]["results"][0]["data"] == {
        "group": "X25519MLKEM768",
        "hybrid_pqc": True,
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
    }
    assert "private" not in str(result) and "untrusted" not in str(result)
    assert not unavailable["success"]
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "prompt", "version", "cipher", "expected"),
    [
        (
            "pl",
            "Jakiej wersji TLS używa moje połączenie?",
            "TLSv1.2",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "TLS 1.2",
        ),
        (
            "en",
            "What TLS version is my connection using?",
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384",
            "TLS 1.3",
        ),
        ("pl", "Czy moje połączenie używa TLS 1.3?", "TLSv1.2", None, "TLS 1.2"),
        (
            "en",
            "Show the TLS version for this connection",
            None,
            "TLS_AES_256_GCM_SHA384",
            None,
        ),
        ("en", "TLS version?", None, None, None),
    ],
)
async def test_client_tls_version_reads_negotiation_without_a_group(
    monkeypatch, language, prompt, version, cipher, expected
):
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    scope = {
        "type": "http",
        "headers": [
            (b"authorization", b"Bearer test"),
            (b"x-forwarded-proto", b"https"),
            (b"x-tls-version", b"untrusted"),
        ],
    }
    if version or cipher:
        connection = SimpleNamespace(
            version=lambda: version,
            cipher=lambda: (cipher, "TLSv1.3", 128) if cipher else None,
        )
        scope["transport"] = SimpleNamespace(
            get_extra_info=lambda key: connection if key == "ssl_object" else None
        )
    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            Request(scope),
            SimpleNamespace(username="admin"),
        )
    assert result["success"] is (expected is not None)
    assert not result.get("confirmation_token")
    assert result["details"]["results"][0]["data"] == {
        "tls_version": version,
        "cipher": cipher if expected else None,
        "basis": "request_tls_transport" if expected else None,
    }
    if expected:
        assert expected in result["message"]
        if cipher:
            assert cipher in result["message"]
    assert "untrusted" not in repr(result)
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.asyncio
async def test_dns_observation_forwards_domain_and_request_without_loading_model(
    monkeypatch,
):
    from api.admin.voice import assistant_session

    dns_query_monitor = import_module("api.network.dns_filter.dns_query_monitor")
    lookup = MagicMock(
        return_value=dns_query_monitor.RpzObservation(
            1_800_000_000, "nxdomain", "A", "gadnet-phishing"
        )
    )
    monkeypatch.setattr(dns_query_monitor, "latest_rpz_observation", lookup)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    request = Request(
        {
            "type": "http",
            "client": ("192.168.10.9", 0),
            "headers": [(b"authorization", b"Bearer test")],
        }
    )
    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Czy filtr DNS zablokował example.com?", conversation_id=uuid4()
            ),
            request,
            SimpleNamespace(username="admin"),
        )
    assert result["success"]
    assert result["details"]["results"][0]["data"]["blocked"] is True
    assert result["details"]["results"][0]["data"]["category"] == "phishing"
    lookup.assert_called_once_with("example.com", "192.168.10.9", after=None)
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.parametrize(
    "case",
    [
        "same",
        "other_address",
        "other_account",
        "other_session",
        "expired",
        "wan",
        "preview",
    ],
)
async def test_dns_followup_rereads_the_domain_only_in_the_current_context(
    monkeypatch, case
):
    from api.admin.voice import assistant_session, status_reads

    monitor = import_module("api.network.dns_filter.dns_query_monitor")
    lookup = MagicMock(
        side_effect=[
            monitor.RpzObservation(1_800_000_000, "nxdomain", "A", "gadnet-phishing"),
            monitor.RpzObservation(
                1_800_000_001, "passthru", "A", "gadnet-zone-private"
            ),
        ]
    )
    monkeypatch.setattr(monitor, "latest_rpz_observation", lookup)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    now = [400.0]
    monkeypatch.setattr(
        assistant_session, "time", SimpleNamespace(monotonic=lambda: now[0])
    )
    username = "admin"
    session = uuid4()
    request = Request({"type": "http", "client": ("192.168.10.9", 0), "headers": []})

    async def plan(prompt):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=session),
            request,
            SimpleNamespace(username=username),
        )

    first = await plan("Dlaczego filtr DNS zablokował example.com?")
    assert first["success"]
    if case == "preview":
        from api.network.dns_filter import domain_lookup
        from api.network.dns_filter.models import DomainLookupResult

        evaluator = AsyncMock(
            return_value=DomainLookupResult(
                domain="example.com", blocked=False, whitelisted=False
            )
        )
        monkeypatch.setattr(domain_lookup, "preview_domain_for_client", evaluator)
        async with voice._voice_job:
            result = await plan("Czy ta domena byłaby zablokowana?")
        assert result["success"]
        details = result["details"]["results"][0]["data"]
        assert details["action"] == "no_matching_rule"
        assert details["basis"] == "configured_dns_policy"
        lookup.assert_called_once()
        evaluator.assert_awaited_once_with(
            "example.com", client_ip="192.168.10.9", device_key=None
        )
        assistant_session.load_inventory.assert_not_awaited()
        return
    if case == "other_account":
        username = "other-admin"
    elif case == "other_session":
        session = uuid4()
    elif case == "other_address":
        request = Request(
            {"type": "http", "client": ("192.168.10.10", 0), "headers": []}
        )
    elif case == "expired":
        now[0] += 300
    elif case == "wan":
        from api.admin.voice.dispatcher import ExecutionResult

        message = "WAN"
        monkeypatch.setitem(
            status_reads._STATUS_READERS,
            "get_wan_address",
            AsyncMock(
                return_value=ExecutionResult(
                    action="get_wan_address",
                    success=True,
                    message=message,
                    speech_text=message,
                )
            ),
        )
        assert (await plan("Jaki jest adres WAN?"))["success"]

    followup = (
        "Dlaczego?" if case == "same" else "Dlaczego router zablokował tę domenę?"
    )
    async with voice._voice_job:
        result = await plan(followup)
    if case in {"same", "other_address"}:
        assert result["success"]
        details = result["details"]["results"][0]["data"]
        assert details["blocked"] is False
        assert details["policy_source"] == "zone"
        assert "private" not in str(result)
        assert lookup.call_count == 2
        lookup.assert_called_with(
            "example.com",
            "192.168.10.10" if case == "other_address" else "192.168.10.9",
            after=None,
        )
    else:
        lookup.assert_called_once()
        assert "Podaj jedną nazwę domeny" in result["message"]
        assert "example.com" not in str(result)
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "preview_prompt", "why_prompt", "observed_prompt"),
    [
        (
            "pl",
            "Czy DNS zablokowałby example.com?",
            "Dlaczego?",
            "Czy router faktycznie ją zablokował?",
        ),
        (
            "en",
            "Would DNS block example.com?",
            "Why?",
            "Did the router actually block it?",
        ),
    ],
)
async def test_dns_followup_keeps_the_preview_domain_and_source(
    monkeypatch, language, preview_prompt, why_prompt, observed_prompt
):
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult
    from api.network.dns_filter import domain_lookup
    from api.network.dns_filter.models import DomainLookupResult

    monitor = import_module("api.network.dns_filter.dns_query_monitor")
    observation = MagicMock(
        return_value=monitor.RpzObservation(
            1_800_000_000, "passthru", "A", "gadnet-zone-private"
        )
    )
    evaluator = AsyncMock(
        side_effect=[
            DomainLookupResult(domain="example.com", blocked=False, whitelisted=False),
            DomainLookupResult(
                domain="example.com",
                blocked=True,
                whitelisted=False,
                source="zone:private",
            ),
        ]
    )
    monkeypatch.setattr(monitor, "latest_rpz_observation", observation)
    monkeypatch.setattr(domain_lookup, "preview_domain_for_client", evaluator)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setitem(
        status_reads._STATUS_READERS,
        "get_wan_address",
        AsyncMock(
            return_value=ExecutionResult(
                action="get_wan_address", success=True, message="WAN", speech_text="WAN"
            )
        ),
    )
    user, identifier = SimpleNamespace(username="admin"), uuid4()

    async def ask(prompt, *, generation="first-login", client="192.0.2.9"):
        request = Request(
            {
                "type": "http",
                "headers": [],
                "client": (client, 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "username": user.username,
                        "sid": "fixture",
                        "auth_proof_id": generation,
                    }
                },
            }
        )
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            user,
        )

    async with voice._voice_job:
        preview = await ask(preview_prompt)
        assert preview["details"]["results"][0]["data"]["action"] == "no_matching_rule"
        assert not (await ask(observed_prompt, generation="second-login"))["success"]
        explained = await ask(why_prompt)
        assert explained["details"]["results"][0]["data"]["action"] == "block"
        observation.assert_not_called()
        observed = await ask(observed_prompt, client="192.0.2.10")
        assert observed["details"]["results"][0]["data"]["blocked"] is False
        assert (await ask("What is the WAN IP?"))["success"]
        assert not (await ask(observed_prompt))["success"]

    observation.assert_called_once_with("example.com", "192.0.2.10", after=None)
    assert evaluator.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "language", "path"),
    [
        ("Gdzie sprawdzę certyfikaty?", "pl", "/admin/certificates"),
        ("Where can I configure Wi-Fi?", "en", "/admin/wifi"),
        (
            "Gdzie skonfiguruję dostęp do usług przez VPN?",
            "pl",
            "/admin/remote-network#rn-peers-section",
        ),
        (
            "Where can I configure VPN access to LAN services?",
            "en",
            "/admin/remote-network#rn-peers-section",
        ),
        ("Gdzie znajdę kopie zapasowe?", "pl", "/admin/settings#settings-maintenance"),
        (
            "Where can I install a router update?",
            "en",
            "/admin/settings#updates-install-btn",
        ),
        (
            "Gdzie znajdę harmonogram aktualizacji?",
            "pl",
            "/admin/settings#settings-system-updates",
        ),
        (
            "Where can I check the update schedule?",
            "en",
            "/admin/settings#settings-system-updates",
        ),
        (
            "Gdzie zwolnić blokadę IPS?",
            "pl",
            "/admin/anomaly#anomaly-ips-blocked-label",
        ),
        (
            "Where can I release an IPS block?",
            "en",
            "/admin/anomaly#anomaly-ips-blocked-label",
        ),
        (
            "Where can I resolve an anomaly alert?",
            "en",
            "/admin/anomaly#anomaly-alerts-label",
        ),
        ("Gdzie zmienić tryb IPS?", "pl", "/admin/anomaly#anomaly-ips-settings"),
        ("Gdzie sprawdzę depozyt kluczy?", "pl", "/admin/recovery#escrow-title"),
        (
            "Gdzie znajdę frazę odzyskiwania?",
            "pl",
            "/admin/recovery#recovery-seed-title",
        ),
        ("Gdzie znajdę eksport danych?", "pl", "/admin/privacy#privacy-subject-title"),
        (
            "Where can I request data erasure?",
            "en",
            "/admin/privacy#privacy-subject-title",
        ),
        (
            "Where can I create a VPN client?",
            "en",
            "/admin/remote-network#rn-peers-section",
        ),
        ("Gdzie skonfigurować szyfrowany DNS?", "pl", "/admin/dns-filter#upstream"),
        ("Jak odzyskać dostęp do routera?", "pl", "/auth/emergency-recovery"),
        ("I can't sign in as an admin", "en", "/auth/emergency-recovery"),
        ("Gdzie zaloguje się domownik?", "pl", "/admin/onboarding-page?view=signin"),
        ("How do I sign in as a member?", "en", "/admin/onboarding-page?view=signin"),
        (
            "Where can I download the CA certificate?",
            "en",
            "/admin/certificates#backups",
        ),
        ("Gdzie utworzyć profil internetu?", "pl", "/admin/internet-access#profiles"),
        ("Where can I review admin alerts?", "en", "/admin/push-protection#alerts"),
        ("Gdzie ustawienia Wi-Fi?", "pl", "/admin/wifi"),
        ("Gdzie dodać klucz publiczny SSH?", "pl", "/admin/settings#settings-ssh"),
        (
            "Where can I change the API rate limits?",
            "en",
            "/admin/settings#settings-section-security_rate_limits",
        ),
    ],
)
async def test_navigation_reply_bypasses_the_busy_model(
    prompt, language, path, monkeypatch
):
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    assert result["details"]["navigation"]["path"] == path
    assert not result.get("confirmation_token")
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "question"),
    [("pl", "Co możesz sprawdzić?"), ("en", "What can you do?")],
)
async def test_capability_reply_uses_the_help_catalog_with_the_model_busy(
    monkeypatch, language, question
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.voice import assistant_session, help_catalog

    user, request = _fixture_admin_request(sid="capability-guide")
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    inventory = AsyncMock()
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)

    async with voice._voice_job:
        reply = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=question, conversation_id=uuid4()),
            request,
            user,
        )

    assert reply["success"] and not reply.get("confirmation_token")
    for operation in (
        "get_wan_address",
        "get_wifi_status",
        "get_dns_runtime",
        "get_update_status",
    ):
        assert (
            help_catalog.READ_EXAMPLES[operation][language == "en"] in reply["message"]
        )
    maintenance.foreground_started.assert_not_awaited()
    inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "status", "question", "path"),
    [
        ("pl", "Czy Wi-Fi działa?", "Gdzie to ustawić?", "/admin/wifi"),
        (
            "en",
            "Is spoken voice feedback enabled?",
            "Where is that setting?",
            "/admin/settings#settings-section-voice_assistant",
        ),
        (
            "en",
            "Will the update fit?",
            "Where can I find that?",
            "/admin/settings#settings-system-updates",
        ),
        (
            "pl",
            "Czy działa geoblokada?",
            "Gdzie to ustawić?",
            "/admin/settings#settings-geoblock",
        ),
        (
            "en",
            "Is P2P port blocking active?",
            "Where is that setting?",
            "/admin/dns-filter#connections",
        ),
        (
            "en",
            "Is the WireGuard server up?",
            "Where can I find that?",
            "/admin/remote-network#rn-server-section",
        ),
        ("pl", "Pokaż pule DHCP", "Gdzie to ustawić?", "/admin/zones"),
        (
            "en",
            "Show the inter-zone access matrix",
            "Where can I find that?",
            "/admin/zones",
        ),
        (
            "en",
            "Show Ethernet ports",
            "Where is that setting?",
            "/admin/ports#ports-panel-title",
        ),
        (
            "pl",
            "Podsumuj zapisane reguły połączeń",
            "Gdzie to ustawić?",
            "/admin/connection-rules",
        ),
        (
            "pl",
            "Pokaż wyjątki DNSSEC",
            "Gdzie to ustawić?",
            "/admin/dns-filter#upstream",
        ),
        (
            "en",
            "Is DNS encrypted?",
            "Where is that setting?",
            "/admin/dns-filter#upstream",
        ),
        (
            "en",
            "Show device DNS overrides",
            "Where can I find that?",
            "/admin/dns-filter#devices",
        ),
        (
            "pl",
            "Jakie mam nazwane listy DNS?",
            "Gdzie to ustawić?",
            "/admin/dns-filter#subtab-named-lists",
        ),
        (
            "en",
            "What conditional DNS presets are available?",
            "Where is that setting?",
            "/admin/dns-filter#conditional-presets",
        ),
    ],
)
async def test_panel_location_uses_the_recent_status_in_the_same_login(
    monkeypatch, language, status, question, path
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    user, request = _fixture_admin_request(sid="panel-location")
    _, other_login = _fixture_admin_request(sid="panel-location")
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    identifier = uuid4()
    for operation in (
        "get_wifi_status",
        "get_voice_feedback_status",
        "get_boot_archive_staging",
        "get_update_download_space",
        "get_router_storage_status",
        "get_geoblock_status",
        "get_p2p_block_status",
        "get_dhcp_pool_status",
        "get_ports_status",
        "get_saved_connection_rules",
        "get_dnssec_exceptions",
        "get_dns_device_overrides",
        "get_dns_named_lists",
        "get_dns_conditional_presets",
    ):
        monkeypatch.setitem(
            status_reads._STATUS_READERS,
            operation,
            AsyncMock(
                return_value=ExecutionResult(
                    action=operation,
                    success=True,
                    message=operation,
                    speech_text=operation,
                )
            ),
        )
    monkeypatch.setattr(
        status_reads,
        "dns_upstream_encryption_snapshot",
        AsyncMock(
            return_value=ExecutionResult(
                action="get_dns_protection",
                success=True,
                message="Encrypted DNS",
                speech_text="Encrypted DNS",
            )
        ),
    )
    monkeypatch.setattr(
        status_reads,
        "wireguard_server_snapshot",
        AsyncMock(
            return_value=ExecutionResult(
                action="get_wireguard_status",
                success=True,
                message="WireGuard server",
                speech_text="WireGuard server",
            )
        ),
    )
    monkeypatch.setattr(
        status_reads,
        "zone_matrix_snapshot",
        AsyncMock(
            return_value=ExecutionResult(
                action="get_zone_matrix",
                success=True,
                message="Zone matrix",
                speech_text="Zone matrix",
            )
        ),
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    async def ask(prompt, *, conversation=identifier, client=request):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            client,
            user,
        )

    async with voice._voice_job:
        assert (await ask(status))["success"]
        assert (await ask(question, client=other_login))["needs_clarification"]
        assert (await ask(question, conversation=uuid4()))["needs_clarification"]
        reply = await ask(question)
        assert reply["details"]["navigation"]["path"] == path
        assert not reply.get("confirmation_token")
        assert (await ask("How much free space does the router have?"))["success"]
        assert (await ask(question))["needs_clarification"]
        assert (await ask(status))["success"]
        scoped = await voice.scoped_conversation_id(request, user, identifier)
        state = assistant_session.conversation(user.username, scoped)
        pages, observed_at = state.panel_topic
        state.panel_topic = (
            pages,
            observed_at - assistant_session._PANEL_LOCATION_TTL_SECONDS,
        )
        assert (await ask(question))["needs_clarification"]

    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_location_after_multiple_reads_asks_which_panel_section_to_open(
    monkeypatch, language
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult
    from api.admin.voice.help_catalog import READ_EXAMPLES

    user, request = _fixture_admin_request(sid="panel-location-multiple")
    identifier = uuid4()
    for operation in (
        "get_geoblock_status",
        "get_p2p_block_status",
        "get_redis_health",
    ):
        monkeypatch.setitem(
            status_reads._STATUS_READERS,
            operation,
            AsyncMock(
                return_value=ExecutionResult(
                    action=operation,
                    success=True,
                    message=operation,
                    speech_text=operation,
                )
            ),
        )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    async def ask(prompt):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            user,
        )

    en = language == "en"
    question = "Where is that setting?" if en else "Gdzie to ustawić?"
    geoblock = READ_EXAMPLES["get_geoblock_status"][en]
    p2p = READ_EXAMPLES["get_p2p_block_status"][en]
    redis = READ_EXAMPLES["get_redis_health"][en]
    async with voice._voice_job:
        assert (await ask(f"{geoblock.rstrip('?')}; {p2p}"))["success"]
        choice = await ask(question)
        assert choice["needs_clarification"] and not choice.get("details")
        assert ("Geographic blocking" if en else "Blokowanie geograficzne") in choice[
            "message"
        ]
        assert (
            "IP connections and ports" if en else "Połączenia IP i porty"
        ) in choice["message"]
        label = (
            "IP connections and ports in DNS filtering"
            if en
            else "Połączenia IP i porty w filtrze DNS"
        )
        assert label in choice["message"]
        assert (await ask(label))["details"]["navigation"][
            "path"
        ] == "/admin/dns-filter#connections"
        followup = (
            "Where can I find P2P port blocking?" if en else "Gdzie znajdę blokadę P2P?"
        )
        assert (await ask(followup))["details"]["navigation"][
            "path"
        ] == "/admin/dns-filter#connections"
        assert (await ask(f"{geoblock.rstrip('?')}; {redis}"))["success"]
        generic = await ask(question)
        assert generic["needs_clarification"] and not generic.get("details")
        assert "Geographic blocking" not in generic["message"]
        assert "Blokowanie geograficzne" not in generic["message"]


@pytest.mark.asyncio
async def test_current_admin_auth_follows_each_request_without_loading_model(
    monkeypatch,
):
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    user = SimpleNamespace(username="admin", roles=["admin"], is_active=True)
    conversation_id = uuid4()

    async with voice._voice_job:
        for prompt, passkey in (
            ("Jak się zalogowałem?", True),
            ("Did my browser present a client certificate?", False),
        ):
            request = Request({"type": "http", "headers": []})
            request.state.user_obj = user
            request.state.user = {"sub": "admin", "auth_method": "certificate"}
            request.state.cert_verified = True
            request.state.cert_username = "admin"
            if passkey:
                request.state.webauthn_admin = True
                request.state.auth_method = "webauthn"
            else:
                request.state.cert_binding = SimpleNamespace(
                    username="admin", two_fa_verified=True
                )
                request.state.tls_cert_verified = True
            result = await voice.plan_assistant_action(
                voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id),
                request,
                user,
            )
            assert result["success"]
            assert result["details"]["results"][0]["data"] == {
                "method": "passkey" if passkey else "client_certificate",
                "client_certificate_verified": None if passkey else True,
            }
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.asyncio
async def test_maintenance_reads_work_while_the_model_is_busy(monkeypatch):
    from api.admin.routes import maintenance as maintenance_routes
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    backup = AsyncMock(return_value={"nightly": {"ok": True, "at": 1_700_000_000}})
    certs = MagicMock(
        return_value={"expires": {"server": 1_900_000_000, "household": None}}
    )
    monkeypatch.setattr(maintenance_routes, "backup_status", backup)
    monkeypatch.setattr(maintenance_routes, "listener_certificate_status", certs)
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    user, identifier = SimpleNamespace(username="admin"), uuid4()

    async with voice._voice_job:
        for prompt, key in (
            ("Czy ostatni backup się udał?", "last_backup"),
            ("Kiedy wygasają certyfikaty HTTPS?", "certificate_expiry"),
        ):
            result = await voice.plan_assistant_action(
                voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
                request,
                user,
            )
            assert result["success"]
            assert key in result["details"]["results"][0]["data"]
            assert not result.get("confirmation_token")

    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()
    backup.assert_awaited_once()
    certs.assert_called_once()


@pytest.mark.asyncio
async def test_connectivity_reads_work_while_the_model_is_busy(monkeypatch):
    from api.admin.voice import assistant_session
    from api.network.ports import service as ports
    from api.network.ports.inventory import Port
    from api.network.wireless.wifi_config import wifi_config_manager

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(type(wifi_config_manager), "is_ready", True)
    monkeypatch.setattr(
        wifi_config_manager,
        "get_wifi_status",
        AsyncMock(return_value={"service_state": "started"}),
    )
    port = Port("eth0", "02:00:00:00:00:01", "builtin", carrier=True)
    monkeypatch.setattr(
        ports, "snapshot", AsyncMock(return_value=([port], {"WAN_IFACE": "eth0"}, {}))
    )
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Czy Wi-Fi działa? Pokaż porty przewodowe",
                conversation_id=uuid4(),
            ),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    wifi, wired = [item["data"] for item in result["details"]["results"]]
    assert wifi["service_state"] == "started"
    assert wired["ports"][0]["role"] == "wan"
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt",
    ["Czy SNI jest monitorowane?", "When was the last SNI observation recorded?"],
)
async def test_sni_status_bypasses_the_busy_model(monkeypatch, prompt):
    from api.admin.voice import assistant_session
    from api.core import config

    settings = SimpleNamespace(SNI_MODE="monitor", SNI_MONITOR_RETENTION_HOURS=12)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(
        config, "get_config", lambda: SimpleNamespace(security=settings)
    )
    runtime = AsyncMock(return_value=([], {"last_retention_write_age_seconds": 5}))
    monkeypatch.setattr("api.admin.voice.security_status._sni_monitor_runtime", runtime)
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    assert result["details"]["results"][0]["data"] == {
        "sni_mode": "monitor",
        "retention_hours": 12,
        "last_retention_write_age_seconds": 5,
    }
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Czy jest aktualizacja GADNET?", "get_update_availability"),
        ("Czy GADNET zakończył rozruch?", "get_startup_status"),
        ("Did GADNET finish starting?", "get_startup_status"),
        ("Pokaż przebieg rozruchu", "get_startup_status"),
        ("Ile trwał rozruch GADNET?", "get_startup_status"),
        ("How long did GADNET take to start?", "get_startup_status"),
        ("Czy panel administratora jest gotowy?", "get_admin_readiness"),
        ("Why won't the admin dashboard open?", "get_admin_readiness"),
        ("Is the admin panel ready?", "get_admin_readiness"),
        ("Czy router ma znane podatności?", "get_vulnerability_status"),
        ("Czy są podatności na tym routerze?", "get_vulnerability_status"),
        ("Does my router have known vulnerabilities?", "get_vulnerability_status"),
        ("What is the CVE report status?", "get_vulnerability_status"),
        ("Ile pakietów jest zainstalowanych na routerze?", "get_installed_software"),
        ("How many packages are installed?", "get_installed_software"),
        ("Czy aktualizacja jeszcze trwa?", "get_update_status"),
        ("Na jakim etapie jest instalacja aktualizacji?", "get_update_status"),
        ("Jaka wersja GADNET działa?", "get_update_status"),
        ("Jaka wersja jest instalowana?", "get_update_status"),
        ("Czy aktualizacja się nie udała?", "get_update_outcome"),
        ("Dlaczego aktualizacja jest zablokowana?", "get_update_outcome"),
        ("Is the update still running?", "get_update_status"),
        ("What stage is the update at?", "get_update_status"),
        ("What GADNET version is installed?", "get_update_status"),
        ("Which version is being installed?", "get_update_status"),
        ("Did the update fail?", "get_update_outcome"),
        ("Why is the update blocked?", "get_update_outcome"),
        ("Czy aktualizacja GADNET jest zaplanowana?", "get_update_schedule"),
        ("When is the update scheduled?", "get_update_schedule"),
        ("Kiedy ostatnio wykonano kopię poza routerem?", "get_offsite_backup_status"),
        ("When was the last successful offsite backup?", "get_offsite_backup_status"),
        ("Z kiedy jest ostatnia sprawdzona kopia?", "get_verified_recovery_point"),
        ("Show the last verified Redis recovery point", "get_verified_recovery_point"),
        ("Czy kopia zapasowa przeszła weryfikację?", "get_backup_status"),
        ("Did the backup pass verification?", "get_backup_status"),
        ("Status powiadomień", "get_notification_status"),
        ("Jakie kanały powiadomień są włączone?", "get_notification_channels"),
        ("Which notification channels are configured?", "get_notification_channels"),
        ("Czy dochodzą powiadomienia?", "get_notification_delivery"),
        ("Are notifications being delivered?", "get_notification_delivery"),
        ("Dlaczego nie dostaję powiadomień?", "get_notification_delivery"),
        ("Why am I not getting notifications?", "get_notification_delivery"),
        ("Pokaż ustawienia alertów administratora", "get_admin_alert_settings"),
        ("Check admin notification settings", "get_admin_alert_settings"),
        ("Podsumuj dziennik audytu", "get_audit_summary"),
        ("Czy ostatnia zmiana konfiguracji się udała?", "get_settings_change"),
        ("Czy ostatni zapis ustawień wymagał restartu?", "get_settings_change"),
        ("Did the last settings save require a restart?", "get_settings_change"),
        ("Ile było nieudanych logowań w ostatniej dobie?", "get_sign_in_audit"),
        ("When was the last failed login?", "get_sign_in_audit"),
        ("Czy ktoś logował się przez SSH?", "get_ssh_sign_in_audit"),
        ("Czy ktoś jest zalogowany przez SSH?", "get_ssh_sessions"),
        ("Pokaż sesje SSH", "get_ssh_sessions"),
        ("Pokaż logowania SSH", "get_ssh_sign_in_audit"),
        ("When does temporary SSH access expire?", "get_ssh_sessions"),
        ("When was the last failed SSH login?", "get_ssh_sign_in_audit"),
        ("When was the last SSH backup?", "get_offsite_backup_status"),
        ("Pokaż ruch internetowy z ostatniej godziny", "get_traffic_summary"),
        ("Podsumuj ruch samego routera", "get_router_traffic"),
        ("Jakie sieci mają dostęp do API?", "get_api_network_status"),
        ("Jak długo router przechowuje dane o ruchu?", "get_retention_status"),
        ("Czy działa PQC?", "get_pqc_status"),
        ("Status pakietu odzyskiwania", "get_recovery_status"),
        ("Status portalu domowników", "get_household_status"),
        ("Czy router działa w trybie VLAN?", "get_topology_status"),
        ("Czy działa serwer DNS?", "get_dns_runtime"),
        ("Czy router omija filtr DNS?", "get_dns_policy_path"),
        ("Pokaż wynik watchdoga DNS", "get_dns_watchdog_status"),
        ("When did the DNS watchdog last run?", "get_dns_watchdog_status"),
        ("Kiedy była ostatnia kontrola rozbieżności LBU?", "get_lbu_drift_status"),
        ("When was the last LBU drift check?", "get_lbu_drift_status"),
        ("Na jakim paśmie działa Wi-Fi?", "get_wifi_radio"),
        ("Dlaczego Wi-Fi nie działa?", "get_wifi_health"),
        ("Why isn't my Wi-Fi working?", "get_wifi_health"),
        ("Czy goście w Wi-Fi widzą się nawzajem?", "get_guest_wifi_policy"),
        ("Can guest Wi-Fi clients see each other?", "get_guest_wifi_policy"),
        ("Czy moje Wi-Fi używa WPA3?", "get_wifi_security"),
        ("Czy moje Wi-Fi ma włączone PMF?", "get_wifi_pmf"),
        ("Czy na Wi-Fi jest wymagane PMF?", "get_wifi_pmf"),
        ("Pokaż politykę PMF", "get_wifi_pmf"),
        ("Is PMF required on my Wi-Fi?", "get_wifi_pmf"),
        ("Ile urządzeń łączy się bez PMF?", "get_wifi_pmf"),
        ("How many Wi-Fi clients use PMF?", "get_wifi_pmf"),
        ("Czy Wi-Fi działa na 5GHz?", "get_wifi_radio"),
        ("Czy działa DoT?", "get_dot_upstream_health"),
        ("Przetestuj walidację DNSSEC", "get_dnssec_runtime"),
        ("Czy DNSSEC odrzuca błędne podpisy?", "get_dnssec_rejection"),
        ("Czy DNSSEC działa przez filtr DNS?", "get_dnssec_path"),
        ("Is the DHCP server running?", "get_dhcp_runtime"),
        ("Czy DHCP rozdaje adresy?", "get_dhcp_runtime"),
        ("Is DHCP handing out IP addresses?", "get_dhcp_runtime"),
        ("Pokaż kondycję routera", "get_router_health"),
        ("Czy działa zapora?", "get_firewall_health"),
        ("Pokaż wynik ostatniej kontroli zapory stref", "get_zone_enforcement_check"),
        ("When was the last zone enforcement check?", "get_zone_enforcement_check"),
        ("Jaka jest brama domyślna WAN?", "get_wan_ipv4_gateway"),
        ("Is the WAN change pending confirmation?", "get_wan_change_status"),
        ("Ile mam reguł routingu?", "get_policy_routing_status"),
        ("Czy na WAN-ie działa CAKE?", "get_wan_sqm_status"),
        ("Jaki jest limit pobierania na WAN?", "get_wan_sqm_status"),
        ("Is WAN download shaping active?", "get_wan_sqm_status"),
        ("Is FRR running?", "get_frr_status"),
        ("Pokaż sesje FRR", "get_frr_peers"),
        ("Czy WAN używa DHCP czy PPPoE?", "get_wan_connection_status"),
        ("Is the WAN link up?", "get_wan_connection_status"),
        ("Jakie jest MTU portu WAN?", "get_wan_interface_mtu"),
        ("What is the WAN MTU?", "get_wan_interface_mtu"),
        ("Czy są problemy z portami?", "get_wired_port_diagnostics"),
        ("Show Ethernet port warnings", "get_wired_port_diagnostics"),
        ("What is the WAN port duplex?", "get_wan_connection_status"),
        ("Czy operator delegował prefiks IPv6?", "get_ipv6_delegation_status"),
        ("Is there an IPv6 default route on the WAN?", "get_wan_ipv6_gateway"),
        ("Jaka jest brama IPv6 na WAN?", "get_wan_ipv6_gateway"),
        ("Ile mam przełączników?", "get_managed_switch_status"),
        ("Does my router see any managed switches?", "get_managed_switch_status"),
        (
            "Czy działa automatyczna synchronizacja przełączników?",
            "get_managed_switch_status",
        ),
        ("Is automatic switch sync enabled?", "get_managed_switch_status"),
        ("Jakiej zapory używa router?", "get_firewall_backend"),
        ("Czy działa geoblokada?", "get_geoblock_status"),
        ("Which countries are blocked?", "get_geoblock_status"),
        ("Czy router blokuje złośliwe adresy IP?", "get_threat_ip_status"),
        ("When were the IP blocklists last refreshed?", "get_threat_ip_status"),
        ("Mam nftables czy iptables?", "get_firewall_backend"),
        ("Which firewall is active?", "get_firewall_backend"),
        ("Is my router using nftables or iptables?", "get_firewall_backend"),
        ("Jakie mam przekierowania portów WAN?", "get_port_forwarding_status"),
        ("Which ports are forwarded on the WAN?", "get_port_forwarding_status"),
        ("Czy mosty sieciowe działają?", "get_bridge_health"),
        ("Czy ochrona przed pętlami działa?", "get_loop_guard_status"),
        ("Show ports blocked by the loop guard", "get_loop_guard_status"),
        ("Ostatnie zdarzenia ochrony przed pętlami", "get_loop_guard_history"),
        ("Show recent loop guard events", "get_loop_guard_history"),
        ("Is Redis running?", "get_redis_health"),
        ("Ile urządzeń czeka na zatwierdzenie?", "get_pending_devices"),
        ("Ile mam urządzeń w izolacji?", "get_isolation_status"),
        ("How many devices are isolated?", "get_isolation_status"),
        ("Kiedy wygasają certyfikaty CA?", "get_ca_certificate_expiry"),
        (
            "Do kiedy jest ważny postkwantowy certyfikat serwera?",
            "get_pq_certificate_expiry",
        ),
        ("Czy łańcuch zaufania jest poprawny?", "get_admin_certificate_chain"),
        ("Sprawdź certyfikat CA do pobrania", "get_distributed_ca_status"),
        ("Jaki certyfikat przedstawia panel administratora?", "get_admin_tls_status"),
        ("Jaki certyfikat przedstawia portal domowników?", "get_household_tls_status"),
        ("Jaki certyfikat przedstawia host postkwantowy?", "get_pq_tls_status"),
        ("Pokaż alerty anomalii", "get_anomaly_alerts"),
        ("Czy system jest aktualny?", "get_system_update_status"),
        ("Is the router up to date?", "get_system_update_status"),
        ("Czy pakiety Alpine są aktualne?", "get_package_update_status"),
        ("Check Alpine package update status", "get_package_update_status"),
        ("Jaka jest temperatura routera?", "get_hardware_status"),
        ("Does the router report low voltage?", "get_hardware_status"),
        ("Ile wolnej pamięci RAM ma router?", "get_router_memory_status"),
        ("How much memory is the router using?", "get_router_memory_status"),
        ("Ile mam miejsca na aktualizacje?", "get_router_storage_status"),
        (
            "Czy nośnik rozruchowy jest tylko do odczytu?",
            "get_boot_media_watchdog_status",
        ),
        ("When was the boot media last checked?", "get_boot_media_watchdog_status"),
        ("Is there enough space to download the update?", "get_update_download_space"),
        ("Czy mam miejsce na pobranie tej aktualizacji?", "get_update_download_space"),
        ("Ile pamięci używa Redis?", "get_redis_memory_status"),
        ("How much memory is Redis using?", "get_redis_memory_status"),
        (
            "Kiedy router zapisał konfigurację na karcie?",
            "get_configuration_save_status",
        ),
        (
            "When was the boot configuration last saved?",
            "get_configuration_save_status",
        ),
        (
            "Czy zapis archiwum po aktualizacji się udał?",
            "get_configuration_save_status",
        ),
        ("Is the boot archive save pending?", "get_configuration_save_status"),
        ("Czy sprzętowy watchdog działa?", "get_watchdog_status"),
        ("Czy czas routera jest zsynchronizowany?", "get_clock_sync_status"),
        ("Czy NTP działa?", "get_clock_sync_status"),
        ("Is the router clock synchronized?", "get_clock_sync_status"),
        ("Kiedy odświeżono zegar rozruchowy?", "get_boot_clock_reference"),
        ("When was the boot clock reference last updated?", "get_boot_clock_reference"),
        ("Kiedy skopiowano logi na nośnik?", "get_log_sync_status"),
        ("When were logs last copied to persistent storage?", "get_log_sync_status"),
        ("Pokaż wynik ostatniej kontroli sesji portalu", "get_session_check_status"),
        ("When was the last portal session check?", "get_session_check_status"),
        ("Which NTP server is the router using?", "get_clock_sync_status"),
        ("Pokaż pule DHCP", "get_dhcp_pool_status"),
        ("Show DHCP pools", "get_dhcp_pool_status"),
        ("Show DHCP reservations", "get_dhcp_pool_status"),
        ("Które serwery NTP odpowiadają?", "get_clock_sources"),
        ("Which NTP servers are responding?", "get_clock_sources"),
        ("Czy router używa NTS?", "get_clock_nts_status"),
        ("Does the router use NTS?", "get_clock_nts_status"),
        ("When was the last automatic service restart?", "get_service_guard_status"),
        ("Jaki jest najnowszy otwarty alert anomalii?", "get_latest_anomaly_alert"),
        ("Show the latest open anomaly alert", "get_latest_anomaly_alert"),
        ("Is the anomaly detection model trained?", "get_anomaly_model_status"),
        ("Ilu mam klientów VPN?", "get_vpn_client_access"),
        ("Check WireGuard client access", "get_vpn_client_access"),
        ("Ilu klientów VPN jest połączonych?", "get_vpn_handshake_status"),
        ("Show recent WireGuard handshakes", "get_vpn_handshake_status"),
        ("Stan odcisków TLS", "get_tls_fingerprint_status"),
        ("Show TLS block matches", "get_tls_fingerprint_status"),
        ("Pokaż blokady odcisków TLS w zaporze", "get_tls_fingerprint_firewall"),
        ("Show loaded TLS fingerprint firewall rules", "get_tls_fingerprint_firewall"),
        ("Czy są aktywne reguły warunkowe DNS?", "get_dns_conditional_status"),
        ("Show conditional DNS status", "get_dns_conditional_status"),
        ("Dlaczego internet nie działa?", "get_internet_diagnostics"),
        ("Why is my internet down?", "get_internet_diagnostics"),
        ("Czy WAN gubi pakiety?", "get_wan_packet_status"),
        ("Show WAN interface errors", "get_wan_packet_status"),
    ],
)
async def test_operations_status_bypasses_the_busy_model(
    monkeypatch, prompt, operation
):
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    reader = AsyncMock(
        return_value=ExecutionResult(
            action=operation, success=True, message="Odczytano", speech_text="Odczytano"
        )
    )
    monkeypatch.setitem(status_reads._STATUS_READERS, operation, reader)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    reader.assert_awaited_once_with("pl")
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "prompt"),
    [
        ("pl", "Czy mam miejsce na tę aktualizację?"),
        ("pl", "Czy jest miejsce na pobranie i podpisany zapis aktualizacji?"),
        ("en", "Is there enough space for updates?"),
        ("en", "Will the update fit?"),
    ],
)
async def test_update_space_question_checks_boot_and_download_with_busy_model(
    monkeypatch, language, prompt
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    readings = {
        "get_boot_archive_staging": {
            "staging_check_passed": False,
            "shortfall_kib": 42,
        },
        "get_update_download_space": {"checked_at": "2026-12-06T06:00:00+00:00"},
    }
    readers = {}
    for action, initial in readings.items():
        result = ExecutionResult(
            action=action,
            success=True,
            message=action,
            speech_text=action,
            details=initial,
        )
        reader = AsyncMock(
            side_effect=[
                result,
                result.model_copy(update={"details": {"fresh": action}}),
            ]
        )
        monkeypatch.setitem(status_reads._STATUS_READERS, action, reader)
        readers[action] = reader
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    user, request = _fixture_admin_request(sid="update-space-pair")
    _, other_login = _fixture_admin_request(sid="update-space-pair")
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    conversation_id = uuid4()
    followup = "Ile brakuje?" if language == "pl" else "How much more space do I need?"

    async def ask(text, *, client=request, identifier=conversation_id):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=text, conversation_id=identifier),
            client,
            user,
        )

    async with voice._voice_job:
        result = await ask(prompt)
        assert (await ask(followup, client=other_login))["needs_clarification"]
        assert (await ask(followup, identifier=uuid4()))["needs_clarification"]
        updated = await ask(followup)
        scope = await voice.scoped_conversation_id(request, user, conversation_id)
        conversation = assistant_session.conversation(user.username, scope)
        conversation.backup_question = (
            "update_storage_checks",
            time.monotonic() - assistant_session._BACKUP_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(followup))["needs_clarification"]

    assert result["success"] and not result.get("confirmation_token")
    assert [item["data"] for item in result["details"]["results"]] == list(
        readings.values()
    )
    assert updated["success"] and not updated.get("confirmation_token")
    assert [item["data"] for item in updated["details"]["results"]] == [
        {"fresh": action} for action in readings
    ]
    for reader in readers.values():
        assert reader.await_args_list == [call(language), call(language)]
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("prompt", "operation", "reader", "target", "kwargs"),
    [
        (
            "Jakie jest MTU portu eth1?",
            "get_wired_port_status",
            "wired_port_status_snapshot",
            "eth1",
            {},
        ),
        (
            "What is the duplex of port eth1?",
            "get_wired_port_status",
            "wired_port_status_snapshot",
            "eth1",
            {},
        ),
        (
            "Ile wolnych adresów zostało w strefie gości?",
            "get_dhcp_pool_status",
            "dhcp_pool_status",
            "gości",
            {},
        ),
        (
            "How many free addresses are left in the zone Guest?",
            "get_dhcp_pool_status",
            "dhcp_pool_status",
            "Guest",
            {},
        ),
        (
            "How many addresses are left in the Guest DHCP pool?",
            "get_dhcp_pool_status",
            "dhcp_pool_status",
            "Guest",
            {},
        ),
        (
            "Ile rezerwacji DHCP jest w strefie gości?",
            "get_dhcp_pool_status",
            "dhcp_pool_status",
            "gości",
            {},
        ),
        (
            "How many DHCP reservations are in zone Guest?",
            "get_dhcp_pool_status",
            "dhcp_pool_status",
            "Guest",
            {},
        ),
        (
            "Czy sesja BGP z 192.0.2.3 działa?",
            "get_bgp_peer_status",
            "bgp_peer_snapshot",
            "192.0.2.3",
            {},
        ),
        (
            "Stan sąsiada OSPF 192.0.2.3",
            "get_ospf_peer_status",
            "ospf_or_bfd_peer_snapshot",
            "192.0.2.3",
            {"ospf": True},
        ),
        (
            "Czy sesja BFD z 192.0.2.3 działa?",
            "get_bfd_peer_status",
            "ospf_or_bfd_peer_snapshot",
            "192.0.2.3",
            {"ospf": False},
        ),
        (
            "Którędy router wyśle ruch do 192.0.2.3?",
            "get_destination_route",
            "destination_route_snapshot",
            "192.0.2.3",
            {},
        ),
        (
            "Kiedy monitor ostatnio zrestartował Redis?",
            "get_service_diagnostics",
            "service_diagnostics_snapshot",
            "redis",
            {},
        ),
        (
            "Is the unbound-resolver service running?",
            "get_service_diagnostics",
            "service_diagnostics_snapshot",
            "unbound-resolver",
            {},
        ),
    ],
)
async def test_targeted_status_preserves_target_under_busy_model(
    monkeypatch, prompt, operation, reader, target, kwargs
):
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    lookup = AsyncMock(
        return_value=ExecutionResult(
            action=operation,
            success=True,
            message="Odczytano",
            speech_text="Odczytano",
        )
    )
    monkeypatch.setattr(status_reads, reader, lookup)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    lookup.assert_awaited_once_with("pl", target, **kwargs)
    maintenance.foreground_started.assert_not_awaited()
    assistant_session.load_inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("prompt", "client", "matched_network"),
    [
        ("Czy mój adres ma dostęp do API?", "192.0.2.9", "192.0.2.0/24"),
        ("Can 2001:db8::9 access the API?", "192.0.2.9", "2001:db8::/32"),
    ],
)
async def test_api_address_question_uses_direct_read_under_busy_model(
    monkeypatch, prompt, client, matched_network
):
    from api.admin.voice import assistant_session
    from api.network.ui import access

    read = AsyncMock(
        return_value=access.NetworkAccessSettings(
            use_static_config=False,
            allowed_networks=[
                access.AllowedNetwork(cidr=matched_network, created_by="admin")
            ],
        )
    )
    monkeypatch.setattr(access, "read_stored_network_access_settings", read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request(
        {
            "type": "http",
            "client": (client, 1234),
            "headers": [(b"authorization", b"Bearer test")],
        }
    )
    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )
    assert result["success"]
    assert result["details"]["results"][0]["data"]["matched_network"] == matched_network
    read.assert_awaited_once_with(primary_only=True)
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Czy mogę połączyć się przez SSH?", "pl"),
        ("Is root login over SSH enabled?", "en"),
    ],
)
async def test_ssh_access_read_bypasses_the_busy_model(monkeypatch, prompt, language):
    from api.admin.ssh import service
    from api.admin.voice import assistant_session

    switches = AsyncMock(return_value={"enabled": True, "allow_root": False})
    monkeypatch.setattr(service, "read_access_switches", switches)
    monkeypatch.setattr(service, "sshd_process_observation", lambda: True)
    monkeypatch.setattr(service, "admin_zone_membership", lambda ip: ip == "192.0.2.9")
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request(
        {
            "type": "http",
            "client": ("192.0.2.9", 1234),
            "headers": [(b"authorization", b"Bearer test")],
        }
    )
    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )
    assert result["success"]
    assert result["details"]["results"][0]["data"] == {
        "configured_enabled": True,
        "configured_root_login": False,
        "sshd_process_observed": True,
        "caller_in_admin_zone": True,
    }
    switches.assert_awaited_once_with()
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "prompt", "count_message"),
    [("pl", "Jakie mam strefy?", "Strefy:"), ("en", "What zones do I have?", "Zones:")],
)
async def test_zone_catalog_reads_primary_without_loading_devices(
    monkeypatch, language, prompt, count_message
):
    from api.admin.voice import assistant_session
    from api.network.zones.manager import zone_manager

    admin = SimpleNamespace(username="zone-catalog-verification")
    request = Request({"type": "http", "headers": [], "client": ("192.0.2.9", 5555)})
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    load = AsyncMock(side_effect=AssertionError("Unexpected full inventory read"))
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    primary = AsyncMock(
        side_effect=[
            [SimpleNamespace(zone_id="guest", zone_name="Guests")],
            [SimpleNamespace(zone_id="guest", zone_name="Visitors")],
            [],
            OSError("private Redis diagnostic"),
        ]
    )
    monkeypatch.setattr(zone_manager, "list_primary_zone_definitions", primary)
    identifier = uuid4()

    async def ask():
        payload = voice.AssistantRequest(prompt=prompt, conversation_id=identifier)
        return await voice.plan_assistant_action(payload, request, admin)

    async with voice._voice_job:
        for expected in ("Guests", "Visitors", None):
            reply = await ask()
            assert reply["success"] and reply["message"].startswith(count_message)
            assert not reply.get("confirmation_token")
            assert reply["details"]["results"][0]["data"] == (
                [{"id": "guest", "name": expected}] if expected else []
            )
        unavailable = await ask()
        assert not unavailable["success"] and "private" not in repr(unavailable)
        assert not unavailable["message"].startswith(count_message)
    assert primary.await_count == 4
    load.assert_not_awaited()


@pytest.mark.parametrize(
    (
        "language",
        "list_prompt",
        "followup",
        "online_followup",
        "assigned_followup",
        "wan_prompt",
    ),
    [
        (
            "pl",
            "Jakie mam strefy?",
            "A ile w każdej?",
            "A ile online?",
            "A ile przypisanych?",
            "Jaki jest adres WAN?",
        ),
        (
            "en",
            "What zones do I have?",
            "And how many in each?",
            "And how many are online?",
            "And how many are assigned?",
            "What is the WAN IP?",
        ),
    ],
)
async def test_zone_count_followup_refreshes_and_stays_in_its_session(
    monkeypatch,
    language,
    list_prompt,
    followup,
    online_followup,
    assigned_followup,
    wan_prompt,
):
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult
    from api.admin.voice.help_catalog import READ_EXAMPLES
    from api.network.zones.manager import zone_manager

    user = SimpleNamespace(username="zone-count-followup")
    identifier = uuid4()
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    directory = AsyncMock(side_effect=AssertionError("Unexpected device directory"))
    monkeypatch.setattr(assistant_session, "load_inventory", directory)
    zones = [SimpleNamespace(zone_id="guest", zone_name="Guests")]
    primary = AsyncMock(return_value=zones)
    monkeypatch.setattr(zone_manager, "list_primary_zone_definitions", primary)

    async def statistics(*, primary_only):
        assert primary_only
        return {
            "total_zones": 1,
            "active_zones": 1,
            "zone_details": {"guest": {"name": "Guests", "device_count": count}},
            "total_devices": count,
            "zones_by_type": {"guest": 1},
        }

    counters = AsyncMock(side_effect=statistics)
    monkeypatch.setattr(zone_manager, "get_zone_statistics", counters)

    def online_answer(value):
        return ExecutionResult(
            action="get_zone_online_devices",
            success=value is not None,
            message="ONLINE" if value is not None else "UNAVAILABLE",
            speech_text="ONLINE" if value is not None else "UNAVAILABLE",
            details={"online_devices": value} if value is not None else {},
        )

    online = AsyncMock(
        side_effect=[
            online_answer(2),
            online_answer(1),
            online_answer(None),
            online_answer(3),
        ]
    )

    async def status(operation, language, **kwargs):
        if operation == "get_online_device_count":
            return ExecutionResult(
                action=operation,
                success=True,
                message="TOTAL",
                speech_text="TOTAL",
                details={"online_devices": 4},
            )
        if operation == "get_wan_address":
            return ExecutionResult(
                action=operation, success=True, message="WAN", speech_text="WAN"
            )
        if operation == "get_zone_online_devices":
            return await online()
        return await status_reads.read_status(operation, language, **kwargs)

    monkeypatch.setattr(assistant_session, "read_status", status)
    monkeypatch.setattr(assistant_session.actions, "read_status", status)

    def request(proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "client": ("192.0.2.9", 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "zone-inventory",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )

    async def ask(prompt, *, conversation_id=identifier, proof="first"):
        payload = voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id)
        return await voice.plan_assistant_action(payload, request(proof), user)

    async with voice._voice_job:
        assert (await ask(followup))["needs_clarification"]
        assert (await ask(online_followup))["needs_clarification"]
        assert (await ask(list_prompt))["success"]
        assert (await ask(followup, conversation_id=uuid4()))["needs_clarification"]
        assert (await ask(followup, proof="second"))["needs_clarification"]
        counters.assert_not_awaited()
        for count in (0, 3):
            reply = await ask(followup)
            assert reply["success"] and not reply.get("confirmation_token")
            assert (
                reply["details"]["results"][0]["data"]["zone_assignment_counts"][0][
                    "device_count"
                ]
                == count
            )
        switched = await ask(online_followup)
        assert switched["success"]
        assert switched["details"]["results"][0]["data"]["online_devices"] == 2
        assert (await ask(followup, conversation_id=uuid4()))["needs_clarification"]
        assert (await ask(followup, proof="second"))["needs_clarification"]
        for observed in (1, None, 3):
            reply = await ask(followup)
            assert reply["success"] == (observed is not None)
            assert not reply.get("confirmation_token")
            data = reply["details"]["results"][0].get("data", {})
            assert data.get("online_devices") == observed
        assert online.await_count == 4
        count = 6
        assert (await ask(assigned_followup))["details"]["results"][0]["data"][
            "zone_assignment_counts"
        ][0]["device_count"] == 6
        count = 7
        assert (await ask(followup))["details"]["results"][0]["data"][
            "zone_assignment_counts"
        ][0]["device_count"] == 7
        online.side_effect = [online_answer(2)]
        assert (await ask(online_followup))["success"]
        scope = await voice.scoped_conversation_id(request("first"), user, identifier)
        state = assistant_session.conversation(user.username, scope)
        state.zone_count_question = assistant_session._ZoneCountQuestion(
            "get_zone_online_devices",
            time.monotonic() - assistant_session._ZONE_INVENTORY_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(followup))["needs_clarification"]

        started = asyncio.Event()
        release = asyncio.Event()

        async def late_list():
            started.set()
            await release.wait()
            return zones

        primary.side_effect = late_list
        delayed = asyncio.create_task(ask(list_prompt))
        try:
            await asyncio.wait_for(started.wait(), timeout=1.0)
            assert (await ask(wan_prompt))["message"] == "WAN"
        finally:
            release.set()
            assert (await delayed)["success"]
        assert (await ask(followup))["needs_clarification"]
        online.side_effect = [online_answer(4)]
        short_total = "Ile jest online?" if language == "pl" else "How many are online?"
        breakdown = "A w każdej?" if language == "pl" else "And in each zone?"
        assert (await ask(short_total))["message"] == "TOTAL"
        assert (await ask(breakdown))["message"] == "ONLINE"
        assert (await ask(wan_prompt))["message"] == "WAN"
        assert (await ask(breakdown))["needs_clarification"]

        started.clear()
        release.clear()

        async def late_online():
            started.set()
            await release.wait()
            return online_answer(5)

        online.side_effect = late_online
        index = 0 if language == "pl" else 1
        delayed = asyncio.create_task(
            ask(READ_EXAMPLES["get_zone_online_devices"][index])
        )
        try:
            await asyncio.wait_for(started.wait(), timeout=1.0)
            assert (await ask(wan_prompt))["message"] == "WAN"
        finally:
            release.set()
            assert (await delayed)["success"]
        assert (await ask(followup))["needs_clarification"]

        statistics_prompt = READ_EXAMPLES["get_zone_statistics"][index].rstrip("?")
        count = 8
        compound = await ask(f"{list_prompt.rstrip('?')}; {statistics_prompt}")
        listed, counted = compound["details"]["results"]
        assert listed["data"] == [{"id": "guest", "name": "Guests"}]
        assert counted["data"]["zone_assignment_counts"][0]["device_count"] == 8
        assert (await ask(followup, conversation_id=uuid4()))["needs_clarification"]
        assert (await ask(followup, proof="second"))["needs_clarification"]
        online.side_effect = [online_answer(2)]
        assert (await ask(online_followup))["message"] == "ONLINE"

        compound = await ask(f"{statistics_prompt}; {wan_prompt}")
        counted, wan = compound["details"]["results"]
        assert counted["data"]["zone_assignment_counts"][0]["device_count"] == 8
        assert wan["message"] == "WAN"
        assert (await ask(followup))["needs_clarification"]
    assert counters.await_count == 6
    directory.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "latest", "today", "day", "wan"),
    [
        (
            "pl",
            "Kiedy była ostatnia blokada IPS?",
            "A dzisiaj?",
            "A w ostatnich 24 godzinach?",
            "Jaki jest adres WAN?",
        ),
        (
            "en",
            "When did IPS last block a device?",
            "And today?",
            "What about the last 24 hours?",
            "What is the WAN IP?",
        ),
    ],
)
async def test_ips_history_followups_refresh_period_within_one_conversation(
    monkeypatch, language, latest, today, day, wan
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    user = SimpleNamespace(username="ips-period-followup")
    identifier = uuid4()
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async def status(operation, language, **kwargs):
        return ExecutionResult(
            action=operation,
            success=True,
            message=operation,
            speech_text=operation,
            details={"period": kwargs.get("target")},
        )

    read = AsyncMock(side_effect=status)
    monkeypatch.setattr(assistant_session, "read_status", read)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    directory = AsyncMock(side_effect=AssertionError("Unexpected device directory"))
    monkeypatch.setattr(assistant_session, "load_inventory", directory)

    async def ask(prompt, conversation=identifier):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            user,
        )

    async with voice._voice_job:
        assert (await ask(today))["needs_clarification"]
        read.assert_not_awaited()
        for prompt, period in (
            (latest, "last_7_days"),
            (today, "today"),
            (day, "last_24h"),
        ):
            result = await ask(prompt)
            assert result["success"] and not result.get("confirmation_token")
            assert result["details"]["results"][0]["data"]["period"] == period
            assert read.await_args.args[0] == "get_ips_drop_history"
        assert (await ask(today, uuid4()))["needs_clarification"]
        assert (await ask(wan))["message"] == "get_wan_address"
        assert (await ask(today))["needs_clarification"]
    directory.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "followup", "explicit_anomaly", "wan"),
    [
        (
            "pl",
            "A krytyczne?",
            "Ile mam krytycznych alertów anomalii?",
            "Jaki jest adres WAN?",
        ),
        (
            "en",
            "And critical ones?",
            "How many critical anomaly alerts are open?",
            "What is the WAN IP?",
        ),
    ],
)
async def test_alert_followup_refreshes_in_scope_and_discards_late_replies(
    monkeypatch, language, followup, explicit_anomaly, wan
):
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult
    from api.admin.voice.help_catalog import READ_EXAMPLES
    from api.detection import anomaly_detector

    user = SimpleNamespace(username="followup-alert-scope")
    identifier = uuid4()
    request = Request(
        {
            "type": "http",
            "headers": [],
            "client": ("192.0.2.9", 1234),
            "state": {
                "verified_passkey_claims": {
                    "type": "access",
                    "sid": "anomaly-alerts",
                    "username": user.username,
                    "auth_proof_id": "first",
                }
            },
        }
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    directory = AsyncMock(side_effect=AssertionError("Unexpected device directory"))
    monkeypatch.setattr(assistant_session, "load_inventory", directory)
    stats = {
        "snapshot_timestamp": datetime.now(UTC).isoformat(),
        "active_alerts": 7,
        "active_severity_distribution": {"critical": 6, "high": 1},
        "active_security_severity_distribution": {"critical": 2},
    }
    read = AsyncMock(return_value=stats)
    monkeypatch.setattr(anomaly_detector, "get_detection_stats", read)

    async def status(operation, language, **kwargs):
        if operation == "get_wan_address":
            return ExecutionResult(
                action=operation, success=True, message="WAN", speech_text="WAN"
            )
        return await status_reads.read_status(operation, language, **kwargs)

    monkeypatch.setattr(assistant_session, "read_status", status)
    security = READ_EXAMPLES["get_security_anomaly_alerts"][language == "en"]

    async def ask(prompt, conversation_id=identifier):
        payload = voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id)
        return await voice.plan_assistant_action(payload, request, user)

    async def targeted(prompt, key, count):
        reply = await ask(prompt)
        assert reply["success"] and not reply.get("confirmation_token"), reply
        data = reply["details"]["results"][0]["data"]
        assert (data["severity"], data[key]) == ("critical", count)

    async with voice._voice_job:
        assert (await ask(followup))["needs_clarification"]
        read.assert_not_awaited()
        assert (await ask(security))["success"]
        assert (await ask(followup, uuid4()))["needs_clarification"]
        await targeted(followup, "active_security_alerts", 2)
        incident = "Czy to włamanie?" if language == "pl" else "Is that an attack?"
        interpreted = await ask(incident)
        assert interpreted["success"] and "2" in interpreted["message"]
        assert (
            interpreted["details"]["navigation"]["path"]
            == "/admin/anomaly#anomaly-alerts-label"
        )
        assert any(
            "nist.gov" in source["url"] for source in interpreted["details"]["sources"]
        )
        stats["active_security_severity_distribution"] = {"critical": 3}
        await targeted(followup, "active_security_alerts", 3)
        read.return_value = {}
        assert not (await ask(followup))["success"]
        read.return_value = stats
        await targeted(followup, "active_security_alerts", 3)
        await targeted(explicit_anomaly, "active_alerts", 6)
        await targeted(followup, "active_alerts", 6)
        scope = await voice.scoped_conversation_id(request, user, identifier)
        state = assistant_session.conversation(user.username, scope)
        state.anomaly_alert_question = (
            "get_anomaly_alerts",
            time.monotonic() - assistant_session._ANOMALY_ALERT_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(followup))["needs_clarification"]
        started = asyncio.Event()
        release = asyncio.Event()

        async def late_stats():
            started.set()
            await release.wait()
            return stats

        read.side_effect = late_stats
        delayed = asyncio.create_task(ask(security))
        try:
            await asyncio.wait_for(started.wait(), timeout=1.0)
            assert (await ask(wan))["message"] == "WAN"
        finally:
            release.set()
            assert (await delayed)["success"]
        assert (await ask(followup))["needs_clarification"]
    directory.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "language"),
    [("Czy MICHAL-LAPTOP jest online?", "pl"), ("Is MICHAL-LAPTOP online?", "en")],
)
async def test_named_presence_reads_latest_discovery_under_busy_model(
    monkeypatch, prompt, language
):
    from datetime import UTC, datetime, timedelta

    from api.admin.voice import assistant_session, device_observations
    from api.admin.voice.assistant_context import Inventory
    from api.core.database_keys import DatabaseKeys

    mac = "02:00:00:00:00:09"
    load = AsyncMock(
        return_value=Inventory(
            devices=[
                {
                    "id": "laptop",
                    "name": "MICHAL-LAPTOP",
                    "mac": mac,
                    "ip": "192.0.2.9",
                },
            ]
        )
    )
    read = AsyncMock(
        return_value={
            "is_online": True,
            "last_seen": (datetime.now(UTC) - timedelta(seconds=10)).isoformat(),
        }
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(
        device_observations, "get_db", lambda: SimpleNamespace(get=read)
    )
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    assert result["details"]["results"][0]["data"]["recently_observed"] is True
    assert "192.0.2.9" not in result["message"]
    read.assert_awaited_once_with(DatabaseKeys.device_info_key(mac))
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "reader_name"),
    [
        ("Dzierżawa DHCP MICHAL-LAPTOP", "describe_lease"),
        ("Diagnostyka DHCP i DNS dla MICHAL-LAPTOP", "describe_device_dhcp_dns"),
        (
            "Czy MICHAL-LAPTOP odnowił dzierżawę DHCP po zmianie strefy?",
            "describe_device_dhcp_dns",
        ),
        (
            "Did MICHAL-LAPTOP renew its DHCP lease after the zone change?",
            "describe_device_dhcp_dns",
        ),
        ("Status zmiany strefy dla MICHAL-LAPTOP", "describe_zone_change"),
        ("Jak jest podłączony MICHAL-LAPTOP?", "describe_device_link"),
        ("Sprawdź sygnał Wi-Fi MICHAL-LAPTOP", "describe_device_wifi"),
        ("Is MICHAL-LAPTOP connected to Wi-Fi?", "describe_device_wifi"),
        ("Czy MICHAL-LAPTOP używa WPA3?", "describe_device_wifi_security"),
        ("Czy MICHAL-LAPTOP ma włączone PMF?", "describe_device_wifi_security"),
        ("Sprawdź zabezpieczenia Wi-Fi MICHAL-LAPTOP", "describe_device_wifi_security"),
        ("Does MICHAL-LAPTOP use WPA3?", "describe_device_wifi_security"),
        ("Check Wi-Fi security for MICHAL-LAPTOP", "describe_device_wifi_security"),
        ("Jakiego szyfru Wi-Fi używa MICHAL-LAPTOP?", "describe_device_wifi_security"),
        (
            "Sprawdź szyfrowanie Wi-Fi dla MICHAL-LAPTOP",
            "describe_device_wifi_security",
        ),
        (
            "What cipher does MICHAL-LAPTOP use on Wi-Fi?",
            "describe_device_wifi_security",
        ),
        (
            "Check Wi-Fi pairwise cipher for MICHAL-LAPTOP",
            "describe_device_wifi_security",
        ),
        ("Czy kamera MICHAL-LAPTOP działa?", "describe_camera"),
        ("Check camera status for MICHAL-LAPTOP", "describe_camera"),
        ("Czy MICHAL-LAPTOP jest w izolacji?", "describe_device_isolation"),
        ("Is MICHAL-LAPTOP isolated?", "describe_device_isolation"),
        ("Czy MICHAL-LAPTOP jest zablokowany?", "describe_device_block"),
        ("Is MICHAL-LAPTOP manually blocked?", "describe_device_block"),
        ("Czy IPS zablokował MICHAL-LAPTOP?", "describe_ips_isolation"),
        ("Is MICHAL-LAPTOP blocked by IPS?", "describe_ips_isolation"),
        ("Kiedy wygasa blokada IPS dla MICHAL-LAPTOP?", "describe_ips_isolation"),
        (
            "Ile danych zużył MICHAL-LAPTOP w ostatniej dobie?",
            "device_traffic_snapshot",
        ),
        (
            "Data usage for MICHAL-LAPTOP over the last 24 hours",
            "device_traffic_snapshot",
        ),
        (
            "Pokaż ruch do routera dla MICHAL-LAPTOP w ostatniej dobie",
            "device_traffic_snapshot",
        ),
        (
            "Pokaż ruch MICHAL-LAPTOP do 192.0.2.10 w ostatniej dobie",
            "device_destination_volume",
        ),
        (
            'Show traffic from "MICHAL-LAPTOP" to 2001:db8::9 over the last 24 hours',
            "device_destination_volume",
        ),
        ("Czy MICHAL-LAPTOP ma internet?", "device_internet_snapshot"),
        (
            "Czy zapora ma reguły dostępu do internetu dla MICHAL-LAPTOP?",
            "device_internet_runtime_snapshot",
        ),
        (
            "Show installed Internet Access rules for MICHAL-LAPTOP",
            "device_internet_runtime_snapshot",
        ),
        (
            "Czy reguły zapory dla MICHAL-LAPTOP są załadowane?",
            "device_firewall_snapshot",
        ),
        (
            'Show installed firewall rules for "MICHAL-LAPTOP"',
            "device_firewall_snapshot",
        ),
        ("Polityka DNS dla MICHAL-LAPTOP", "device_dns_snapshot"),
        (
            "Czy router zablokował example.com na MICHAL-LAPTOP?",
            "named_device_dns_observation",
        ),
        (
            "Dokąd router przekierowuje DNS urządzenia MICHAL-LAPTOP?",
            "named_device_dns_path",
        ),
        ("Show DNS redirects for MICHAL-LAPTOP", "named_device_dns_path"),
        (
            "Would example.com be blocked on device MICHAL-LAPTOP?",
            "named_dns_preview",
        ),
        ("SafeSearch dla MICHAL-LAPTOP", "named_safe_search_snapshot"),
        ("Show SafeSearch for MICHAL-LAPTOP", "named_safe_search_snapshot"),
        ("Trasa z MICHAL-LAPTOP do 203.0.113.1", "device_route_preview"),
        ('Show the route from "MICHAL-LAPTOP" to 203.0.113.1', "device_route_preview"),
        (
            "Trasa z MICHAL-LAPTOP do 2001:db8:30::1 z adresu źródłowego 2001:db8:20::9",
            "device_route_preview",
        ),
        (
            'Show the route from "MICHAL-LAPTOP" to 2001:db8:30::1 using source 2001:db8:20::9',
            "device_route_preview",
        ),
        (
            "Co ostatnio zmieniło się dla urządzenia MICHAL-LAPTOP?",
            "entity_history_snapshot",
        ),
        ("Show security history for MICHAL-LAPTOP", "entity_history_snapshot"),
        ("Kiedy wygasa certyfikat MICHAL-LAPTOP?", "describe_device_certificate"),
        ("Czy MICHAL-LAPTOP ma aktywną sesję portalu?", "describe_device_session"),
        ("Czy MICHAL-LAPTOP ma dostęp do usługi AI ChatGPT?", "device_ai_snapshot"),
        ("Czy drukarka MICHAL-LAPTOP działa?", "describe_printer"),
        ("Check last print job for MICHAL-LAPTOP", "describe_printer"),
        ("Czy MICHAL-LAPTOP może drukować przez proxy IPP?", "describe_print_proxy"),
        ("Can MICHAL-LAPTOP print through the IPP proxy?", "describe_print_proxy"),
        ("Ile stron może jeszcze wydrukować MICHAL-LAPTOP?", "describe_print_quota"),
        ("How many pages can MICHAL-LAPTOP still print?", "describe_print_quota"),
        ("Sprawdź limit druku dla MICHAL-LAPTOP", "describe_print_quota"),
        ("Check printing quota for MICHAL-LAPTOP", "describe_print_quota"),
        (
            "Czy MICHAL-LAPTOP może połączyć się z 8.8.8.8 na porcie 443?",
            "device_internet_destination_snapshot",
        ),
        (
            "Can MICHAL-LAPTOP reach 8.8.8.8:443?",
            "device_internet_destination_snapshot",
        ),
        (
            "Czy MICHAL-LAPTOP może połączyć się z 8.8.8.8 na porcie UDP 443?",
            "device_internet_destination_snapshot",
        ),
        (
            "Can MICHAL-LAPTOP reach 8.8.8.8:443/TCP?",
            "device_internet_destination_snapshot",
        ),
        (
            "Ostatnie blokady internetu dla MICHAL-LAPTOP",
            "device_internet_refusals_snapshot",
        ),
        (
            "Show recent internet access refusals for MICHAL-LAPTOP",
            "device_internet_refusals_snapshot",
        ),
        (
            "Dlaczego MICHAL-LAPTOP nie ma internetu?",
            "device_internet_diagnostics_snapshot",
        ),
        (
            "Why can't MICHAL-LAPTOP connect to the internet?",
            "device_internet_diagnostics_snapshot",
        ),
    ],
)
async def test_device_network_views_bypass_busy_model(monkeypatch, prompt, reader_name):
    from api.admin.voice import (
        assistant_session,
        device_access,
        device_ai,
        device_certificate,
        device_dns,
        device_internet_diagnostics,
        device_network_state,
        device_observations,
        device_routing,
        device_session,
        device_traffic_history,
        dns_path_status,
        dns_preview,
        entity_history,
        network_observations,
        peripheral_status,
        safe_search_status,
    )
    from api.admin.voice.assistant_context import Inventory

    mac = "02:00:00:00:00:09"
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(
            return_value=Inventory(
                devices=[
                    {
                        "id": "laptop",
                        "name": "MICHAL-LAPTOP",
                        "mac": mac,
                    }
                ]
            )
        ),
    )
    reader = AsyncMock(
        return_value={"success": True, "message": "Odczytano", "data": {}}
    )
    source = {
        "describe_camera": peripheral_status,
        "describe_printer": peripheral_status,
        "describe_print_proxy": peripheral_status,
        "describe_print_quota": peripheral_status,
        "describe_device_isolation": device_observations,
        "describe_device_link": device_observations,
        "describe_device_wifi": device_observations,
        "describe_device_wifi_security": device_observations,
        "device_traffic_snapshot": network_observations,
        "device_destination_volume": device_traffic_history,
        "device_internet_snapshot": device_access,
        "device_firewall_snapshot": device_access,
        "device_internet_runtime_snapshot": device_access,
        "device_internet_destination_snapshot": device_access,
        "device_internet_refusals_snapshot": device_access,
        "device_internet_diagnostics_snapshot": device_internet_diagnostics,
        "device_dns_snapshot": device_dns,
        "entity_history_snapshot": entity_history,
        "named_device_dns_observation": device_dns,
        "named_device_dns_path": dns_path_status,
        "named_dns_preview": dns_preview,
        "named_safe_search_snapshot": safe_search_status,
        "device_route_preview": device_routing,
        "describe_device_certificate": device_certificate,
        "describe_device_session": device_session,
        "device_ai_snapshot": device_ai,
    }.get(reader_name, device_network_state)
    monkeypatch.setattr(source, reader_name, reader)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    if reader_name == "device_ai_snapshot":
        reader.assert_awaited_once_with("MICHAL-LAPTOP", "laptop", mac, "pl", "ChatGPT")
    elif reader_name == "device_dns_snapshot":
        reader.assert_awaited_once_with("MICHAL-LAPTOP", "laptop", mac, "pl")
    elif reader_name in {"named_device_dns_observation", "named_dns_preview"}:
        reader.assert_awaited_once_with("MICHAL-LAPTOP", mac, "example.com", "pl")
    elif reader_name == "device_internet_destination_snapshot":
        protocol = "udp" if "UDP" in prompt else "tcp" if "TCP" in prompt else None
        reader.assert_awaited_once_with(
            "MICHAL-LAPTOP", mac, "8.8.8.8", 443, "pl", protocol=protocol
        )
    elif reader_name == "device_internet_diagnostics_snapshot":
        reader.assert_awaited_once_with("MICHAL-LAPTOP", mac, "pl", requester="admin")
    elif reader_name == "device_route_preview":
        if "203.0.113.1" in prompt:
            reader.assert_awaited_once_with(
                "MICHAL-LAPTOP",
                mac,
                "203.0.113.1",
                "pl",
                source_ip=None,
                selectors=None,
            )
        else:
            reader.assert_awaited_once_with(
                "MICHAL-LAPTOP",
                mac,
                "2001:db8:30::1",
                "pl",
                source_ip="2001:db8:20::9",
                selectors=None,
            )
    elif reader_name == "entity_history_snapshot":
        reader.assert_awaited_once_with(
            "device",
            "MICHAL-LAPTOP",
            mac,
            "security" if "security" in prompt else None,
            "pl",
        )
    elif reader_name == "device_traffic_snapshot":
        reader.assert_awaited_once_with(
            "MICHAL-LAPTOP",
            mac,
            "admin",
            "pl",
            hours=24,
            traffic_class="router" if "do routera" in prompt else None,
        )
    elif reader_name == "device_destination_volume":
        reader.assert_awaited_once_with(
            "MICHAL-LAPTOP",
            mac,
            "admin",
            "pl",
            hours=24,
            destination="192.0.2.10" if prompt.startswith("Pokaż") else "2001:db8::9",
        )
    else:
        reader.assert_awaited_once_with("MICHAL-LAPTOP", mac, "pl")
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "language", "scope", "target", "label"),
    [
        (
            "Czy strefa Goście ma dostęp do usługi AI ChatGPT?",
            "pl",
            "zone",
            "guest",
            "Goście",
        ),
        ("Can account Ola use AI service ChatGPT?", "en", "user", "ola", "Ola"),
    ],
)
async def test_scoped_ai_bypasses_busy_model(
    monkeypatch, fresh_directory_cache, prompt, language, scope, target, label
):
    from api.admin.routes import users
    from api.admin.voice import assistant_session, device_ai
    from api.network.zones import manager

    zones = AsyncMock(
        return_value=[SimpleNamespace(zone_id="guest", zone_name="Goście")]
    )
    accounts = AsyncMock(return_value=[{"username": "ola", "display_name": "Ola"}])
    monkeypatch.setattr(
        manager, "zone_manager", SimpleNamespace(is_initialized=True, list_zones=zones)
    )
    monkeypatch.setattr(users, "_fetch_all_users_batch", accounts)
    read = AsyncMock(return_value={"success": True, "message": "OK", "data": {}})
    monkeypatch.setattr(device_ai, "scoped_ai_snapshot", read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    read.assert_awaited_once_with(label, scope, target, language, "ChatGPT")
    assert zones.await_count == (scope == "zone")
    assert accounts.await_count == (scope == "user")
    if scope == "user":
        accounts.assert_awaited_once_with(include_credential_counts=False)
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "operation", "reader_name"),
    [
        (
            "Czy konto Ola Nowak jest aktywne?",
            "get_account_status",
            "named_account_snapshot",
        ),
        ("Czy konto Oli jest aktywne?", "get_account_status", "named_account_snapshot"),
        (
            "Czy Ola dokończyła rejestrację?",
            "get_account_enrolment",
            "account_enrolment_snapshot",
        ),
        (
            "Does Ola Nowak have an active enrollment link?",
            "get_account_enrolment",
            "account_enrolment_snapshot",
        ),
        ("Jaką rolę ma Ola Nowak?", "get_account_roles", "account_roles_snapshot"),
        ("What roles does Ola have?", "get_account_roles", "account_roles_snapshot"),
        (
            "Sprawdź domyślne ustawienia GADNET Browser dla Oli",
            "get_account_browser_defaults",
            "account_browser_defaults_snapshot",
        ),
        (
            "What are the GADNET Browser defaults for Ola Nowak?",
            "get_account_browser_defaults",
            "account_browser_defaults_snapshot",
        ),
        (
            "Czy Ola ma włączone narzędzia deweloperskie?",
            "get_account_browser_devtools",
            "account_browser_devtools_snapshot",
        ),
        (
            "Are browser developer tools enabled for Ola Nowak?",
            "get_account_browser_devtools",
            "account_browser_devtools_snapshot",
        ),
        (
            "Ile sparowanych przeglądarek ma Ola?",
            "get_account_browser_pairing",
            "account_browser_pairing_snapshot",
        ),
        (
            "When was Ola Nowak's GADNET Browser last seen?",
            "get_account_browser_pairing",
            "account_browser_pairing_snapshot",
        ),
        (
            "Co GADNET Browser zablokował dziś u Oli?",
            "get_account_browser_blocks",
            "account_browser_blocks_snapshot",
        ),
        (
            "How many blocks did GADNET Browser report for Ola Nowak in the last 7 days?",
            "get_account_browser_blocks",
            "account_browser_blocks_snapshot",
        ),
        (
            "Czy Ola ma aktywny wyjątek opiekuna?",
            "get_account_guardian_status",
            "account_guardian_snapshot",
        ),
        (
            "Pending unlock requests for Ola Nowak",
            "get_account_guardian_status",
            "account_guardian_snapshot",
        ),
        (
            "Czy Ola ma aktywny wyjątek opiekuna dla example.com?",
            "get_account_guardian_domain",
            "account_guardian_domain_snapshot",
        ),
        (
            "When does Ola Nowak's guardian exception for example.com expire?",
            "get_account_guardian_domain",
            "account_guardian_domain_snapshot",
        ),
        (
            "Sprawdź stan konta Oli Nowak",
            "get_account_status",
            "named_account_snapshot",
        ),
        (
            "Does account Ola Nowak have a passkey?",
            "get_account_status",
            "named_account_snapshot",
        ),
        (
            "Sprawdź politykę sesji dla Oli",
            "get_account_session_policy",
            "account_session_policy_snapshot",
        ),
        (
            "What session policy applies to Ola Nowak?",
            "get_account_session_policy",
            "account_session_policy_snapshot",
        ),
        ("Ile sesji ma Ola?", "get_account_sessions", "account_sessions_snapshot"),
        (
            "Where is Ola Nowak logged in?",
            "get_account_sessions",
            "account_sessions_snapshot",
        ),
    ],
)
async def test_named_account_reads_only_user_inventory_while_model_busy(
    monkeypatch, fresh_directory_cache, prompt, operation, reader_name
):
    from api.admin.routes import users
    from api.admin.voice import account_status, assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    accounts = AsyncMock(return_value=[{"username": "ola", "full_name": "Ola Nowak"}])
    monkeypatch.setattr(users, "_fetch_all_users_batch", accounts)
    read = AsyncMock(
        return_value=ExecutionResult(
            action=operation, success=True, message="OK", speech_text="OK"
        )
    )
    monkeypatch.setattr(account_status, reader_name, read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_zone_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    if operation == "get_account_session_policy":
        read.assert_awaited_once_with("ola", "pl", device_mac=None)
    elif operation == "get_account_browser_blocks":
        read.assert_awaited_once_with("ola", "pl", days=1 if "dziś" in prompt else 7)
    elif operation == "get_account_guardian_domain":
        read.assert_awaited_once_with("ola", "pl", target="example.com")
    else:
        read.assert_awaited_once_with("ola", "pl")
    accounts.assert_awaited_once_with(include_credential_counts=False)
    assistant_session.load_inventory.assert_not_awaited()
    assistant_session.load_zone_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt",
    [
        "Sprawdź politykę sesji dla Oli na urządzeniu MICHAL-LAPTOP",
        "What session policy applies to Ola on MICHAL-LAPTOP?",
        "Kiedy zmienią się ograniczenia sesji dla Oli na urządzeniu MICHAL-LAPTOP?",
        "When will the session restrictions change for Ola on MICHAL-LAPTOP?",
    ],
)
async def test_named_session_policy_resolves_the_device_while_model_busy(
    monkeypatch, fresh_directory_cache, prompt
):
    from api.admin.routes import users
    from api.admin.voice import account_status, assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    mac = "02:00:00:00:00:09"
    accounts = AsyncMock(return_value=[{"username": "ola", "full_name": "Ola Nowak"}])
    monkeypatch.setattr(users, "_fetch_all_users_batch", accounts)
    inventory = Inventory(
        devices=[{"id": mac, "mac": mac, "name": "MICHAL-LAPTOP"}],
        loaded_reads=frozenset(),
    )
    load = AsyncMock(return_value=inventory)
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    read = AsyncMock(
        return_value=ExecutionResult(
            action="get_account_session_policy",
            success=True,
            message="Policy",
            speech_text="Policy",
        )
    )
    monkeypatch.setattr(account_status, "account_session_policy_snapshot", read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    read.assert_awaited_once_with("ola", "pl", device_mac=mac)
    load.assert_awaited_once_with(read_only=True)
    accounts.assert_awaited_once_with(include_credential_counts=False)
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
async def test_named_account_read_reuses_only_the_name_directory(
    monkeypatch, fresh_directory_cache
):
    from api.admin.routes import users
    from api.admin.voice import account_status, assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    read_users = AsyncMock(
        return_value=[{"username": "ola", "full_name": "Ola Nowak", "roles": ["user"]}]
    )
    read_account = AsyncMock(
        side_effect=[
            ExecutionResult(
                action="get_account_status",
                success=True,
                message=state,
                speech_text=state,
            )
            for state in ("Active", "Disabled", "Renamed")
        ]
    )
    monkeypatch.setattr(users, "_fetch_all_users_batch", read_users)
    monkeypatch.setattr(account_status, "named_account_snapshot", read_account)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    for prompt, expected in (
        ("Czy konto Oli jest aktywne?", "Active"),
        ("Czy konto Ola Nowak jest aktywne?", "Disabled"),
    ):
        reply = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )
        assert reply["success"] and expected in reply["message"]
    read_users.assert_awaited_once_with(include_credential_counts=False)
    assert read_account.await_count == 2

    read_users.return_value = [
        {"username": "ola", "full_name": "Ola Zielińska", "roles": ["user"]}
    ]
    await users._invalidate_cache()
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "en")
    reply = await voice.plan_assistant_action(
        voice.AssistantRequest(
            prompt="Check account status for Ola Zielińska", conversation_id=uuid4()
        ),
        request,
        SimpleNamespace(username="admin"),
    )
    assert reply["success"] and "Renamed" in reply["message"]
    assert read_users.await_count == 2
    assert read_account.await_count == 3


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "prompt", "unavailable"),
    [
        ("pl", "Czy konto Oli jest aktywne?", "Katalog kont jest chwilowo niedostępny"),
        (
            "en",
            "Check account status for Ola",
            "The account directory is temporarily unavailable",
        ),
    ],
)
async def test_named_account_read_distinguishes_unavailable_directory(
    monkeypatch, fresh_directory_cache, language, prompt, unavailable
):
    from api.admin.routes import users
    from api.admin.voice import account_status, assistant_session

    read_users = AsyncMock(side_effect=OSError("internal source failure"))
    read_account = AsyncMock()
    monkeypatch.setattr(users, "_fetch_all_users_batch", read_users)
    monkeypatch.setattr(account_status, "named_account_snapshot", read_account)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    for _ in range(2):
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )
        assert not result["success"]
        assert unavailable in result["message"]
        assert "internal source failure" not in result["message"]
    read_account.assert_not_awaited()
    assert read_users.await_count == 2


@pytest.mark.asyncio
async def test_zone_access_reads_only_the_zone_catalog_while_model_is_busy(monkeypatch):
    from api.admin.voice import assistant_session
    from api.network.zones import manager

    read_zones = AsyncMock(
        return_value=[
            SimpleNamespace(
                zone_id="guest",
                zone_name="Goście",
                internet_access=True,
                inter_zone_access={"trusted": False},
            ),
            SimpleNamespace(
                zone_id="trusted",
                zone_name="Zaufana",
                internet_access=True,
                inter_zone_access={"guest": True},
            ),
        ]
    )
    monkeypatch.setattr(
        manager,
        "zone_manager",
        SimpleNamespace(is_initialized=True, list_zones=read_zones),
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Czy goście mają dostęp do strefy zaufanej?",
                conversation_id=uuid4(),
            ),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    directions = result["details"]["results"][0]["data"]["directions"]
    assert [row["allowed"] for row in directions] == [False, True]
    read_zones.assert_awaited_once()
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
async def test_zone_tls_policy_bypasses_model_and_reads_primary_policy(monkeypatch):
    from api.admin.voice import assistant_session
    from api.network.tls_fingerprint.manager import tls_fingerprint_manager
    from api.network.tls_fingerprint.models import ZoneTLSFingerprintPolicy
    from api.network.zones import manager

    read_zones = AsyncMock(
        return_value=[
            SimpleNamespace(
                zone_id="guest",
                zone_name="Goście",
                internet_access=True,
            )
        ]
    )
    monkeypatch.setattr(
        manager,
        "zone_manager",
        SimpleNamespace(is_initialized=True, list_zones=read_zones),
    )
    policy = AsyncMock(
        return_value=ZoneTLSFingerprintPolicy(
            zone_id="guest", enabled=True, enforcement_mode="log_only"
        )
    )
    monkeypatch.setattr(tls_fingerprint_manager, "get_zone_policy", policy)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Polityka odcisków TLS w strefie Goście", conversation_id=uuid4()
            ),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    assert result["details"]["results"][0]["data"]["policy_mode"] == "log_only"
    policy.assert_awaited_once_with("guest", primary_only=True)
    read_zones.assert_awaited_once()
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "reader_module", "reader_name"),
    [
        (
            "Czy LAPTOP może połączyć się z LASER?",
            "device_access",
            "device_access_snapshot",
        ),
        ("Czy LAPTOP wykryje LASER?", "mdns_status", "mdns_device_path_snapshot"),
        (
            "Can LAPTOP discover LASER via mDNS?",
            "mdns_status",
            "mdns_device_path_snapshot",
        ),
        (
            "Dlaczego LAPTOP nie wykrywa LASER?",
            "mdns_status",
            "mdns_device_path_snapshot",
        ),
        (
            "Why can't LAPTOP discover LASER over mDNS?",
            "mdns_status",
            "mdns_device_path_snapshot",
        ),
        (
            "Czy rejestrator LAPTOP ma dostęp do kamery LASER?",
            "peripheral_status",
            "camera_recorder_path_snapshot",
        ),
        (
            "Can recorder LAPTOP reach camera LASER?",
            "peripheral_status",
            "camera_recorder_path_snapshot",
        ),
        (
            "Can recorder LAPTOP reach camera LASER over IPv6?",
            "peripheral_status",
            "camera_recorder_path_snapshot",
        ),
        (
            "Czy rejestrator LAPTOP ma dostęp do kamery LASER po IPv6?",
            "peripheral_status",
            "camera_recorder_path_snapshot",
        ),
        (
            "Czy LAPTOP może drukować bezpośrednio na drukarce LASER?",
            "peripheral_status",
            "direct_print_path_snapshot",
        ),
        (
            "Can LAPTOP print directly to printer LASER over IPv6?",
            "peripheral_status",
            "direct_print_path_snapshot",
        ),
    ],
)
async def test_device_pair_read_resolves_both_devices_and_bypasses_the_busy_model(
    monkeypatch,
    prompt,
    reader_module,
    reader_name,
):
    from importlib import import_module

    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory

    a = {"id": "laptop", "name": "LAPTOP", "mac": "02:00:00:00:00:01", "type": "laptop"}
    b = {"id": "laser", "name": "LASER", "mac": "02:00:00:00:00:02", "type": "printer"}
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(return_value=Inventory(devices=[a, b])),
    )
    read = AsyncMock(return_value={"success": True, "message": "Odczytano", "data": {}})
    monkeypatch.setattr(
        import_module(f"api.admin.voice.{reader_module}"), reader_name, read
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    read.assert_awaited_once_with(
        {key: a[key] for key in ("name", "mac")},
        {key: b[key] for key in ("name", "mac")},
        "pl",
        **({"ipv6": True} if "IPv6" in prompt else {}),
    )
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "language,initial,followup,reader_name",
    [
        (
            "pl",
            "Czy MICHAL-LAPTOP ma aktywną sesję portalu?",
            "A kiedy wygasa jego sesja?",
            "describe_device_session",
        ),
        (
            "en",
            "Does MICHAL-LAPTOP have an active portal session?",
            "When does its portal session expire?",
            "describe_device_session",
        ),
        (
            "pl",
            "Czy MICHAL-LAPTOP jest zablokowany?",
            "A czy to urządzenie jest zablokowane?",
            "describe_device_block",
        ),
        (
            "en",
            "Is MICHAL-LAPTOP blocked?",
            "When does its block expire?",
            "describe_device_block",
        ),
        (
            "pl",
            "Czy IPS zablokował MICHAL-LAPTOP?",
            "A kiedy wygasa jego blokada IPS?",
            "describe_ips_isolation",
        ),
        (
            "en",
            "Is MICHAL-LAPTOP isolated by the IPS?",
            "And did the IPS isolate it?",
            "describe_ips_isolation",
        ),
    ],
)
async def test_device_followup_uses_only_the_current_conversation(
    monkeypatch, language, initial, followup, reader_name
):
    from api.admin.voice import assistant_session, device_network_state, device_session
    from api.admin.voice.assistant_context import Inventory

    mac = "02:00:00:00:00:09"
    inventory = Inventory(
        devices=[{"id": "device-9", "name": "MICHAL-LAPTOP", "mac": mac}]
    )
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    read = AsyncMock(return_value={"success": True, "message": "OK", "data": {}})
    source = (
        device_session
        if reader_name == "describe_device_session"
        else device_network_state
    )
    monkeypatch.setattr(source, reader_name, read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    identifier = uuid4()

    async def ask(prompt, conversation=identifier, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            SimpleNamespace(username=username),
        )

    async with voice._voice_job:
        assert (await ask(initial))["success"]
        assert (await ask(followup))["success"]
        assert (await ask(followup, uuid4()))["needs_clarification"]
        assert (await ask(followup, username="second-admin"))["needs_clarification"]
        inventory.devices[:] = [
            {"id": "replacement", "name": "device-9", "mac": "02:00:00:00:00:12"}
        ]
        assert (await ask(followup))["needs_clarification"]

    assert read.await_count == 2
    read.assert_awaited_with("MICHAL-LAPTOP", mac, language)
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "initial", "followups"),
    [
        (
            "pl",
            "Dlaczego MICHAL-LAPTOP nie ma internetu?",
            ("A DNS?", "A blokada?", "A DHCP?", "A przekierowanie DNS?"),
        ),
        (
            "en",
            "Why can't MICHAL-LAPTOP connect to the internet?",
            ("What about DNS?", "And isolation?", "And DHCP?", "And DNS redirects?"),
        ),
    ],
)
async def test_device_diagnostic_followups_keep_the_device_only_in_current_session(
    monkeypatch, language, initial, followups
):
    from dataclasses import replace

    from api.admin.voice import (
        assistant_session,
        device_dns,
        device_internet_diagnostics,
        device_network_state,
        dns_path_status,
    )
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    mac = "02:00:00:00:00:09"
    device = {"id": "laptop", "name": "MICHAL-LAPTOP", "mac": mac}
    inventory = Inventory(devices=[device])
    diagnosis, dns, block, lease, redirect_read = [
        AsyncMock(return_value={"success": True, "message": "OK", "data": {}})
        for _ in range(5)
    ]
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(
        assistant_session,
        "read_status",
        AsyncMock(
            return_value=ExecutionResult(
                success=True, action="get_wan_address", message="WAN", speech_text="WAN"
            )
        ),
    )
    monkeypatch.setattr(
        device_internet_diagnostics, "device_internet_diagnostics_snapshot", diagnosis
    )
    monkeypatch.setattr(device_dns, "device_dns_snapshot", dns)
    monkeypatch.setattr(device_network_state, "describe_device_block", block)
    monkeypatch.setattr(device_network_state, "describe_lease", lease)
    monkeypatch.setattr(dns_path_status, "named_device_dns_path", redirect_read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    identifier = uuid4()

    async def ask(prompt, *, conversation=identifier, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            SimpleNamespace(username=username),
        )

    async with voice._voice_job:
        assert (await ask(initial))["success"]
        for question in followups:
            assert (await ask(question))["success"]
        assert (await ask(followups[0], conversation=uuid4()))["needs_clarification"]
        assert (await ask(followups[0], username="another-admin"))[
            "needs_clarification"
        ]
        assert (await ask("Jaki jest adres WAN?"))["success"]
        assert (await ask(followups[0]))["needs_clarification"]

        assert (await ask(initial))["success"]
        inventory.devices[:] = [{**device, "mac": "02:00:00:00:00:12"}]
        assert (await ask(followups[0]))["needs_clarification"]
        inventory.devices[:] = [device]

        assert (await ask(initial))["success"]
        state = assistant_session.conversation("admin", identifier)
        context = state.device_diagnostic_request
        assert context is not None
        state.device_diagnostic_request = replace(
            context, asked_at=context.asked_at - 301
        )
        assert (await ask(followups[0]))["needs_clarification"]

        assert (await ask(initial))["success"]
        started, release = asyncio.Event(), asyncio.Event()

        async def delayed_inventory(**_kwargs):
            started.set()
            await release.wait()
            return inventory

        monkeypatch.setattr(assistant_session, "load_inventory", delayed_inventory)
        pending = asyncio.create_task(ask(followups[0]))
        try:
            await asyncio.wait_for(started.wait(), timeout=1)
            assert (await ask("Jaki jest adres WAN?"))["success"]
        finally:
            release.set()
            late = await asyncio.wait_for(pending, timeout=1)
        assert late["needs_clarification"]

    dns.assert_awaited_once_with("MICHAL-LAPTOP", "laptop", mac, language)
    block.assert_awaited_once_with("MICHAL-LAPTOP", mac, language)
    lease.assert_awaited_once_with("MICHAL-LAPTOP", mac, language)
    redirect_read.assert_awaited_once_with("MICHAL-LAPTOP", mac, language)
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "named", "signal", "pmf", "access_point"),
    [
        (
            "pl",
            "Czy MICHAL-LAPTOP używa WPA3?",
            "A sygnał?",
            "A PMF?",
            "Czy moje Wi-Fi używa WPA3?",
        ),
        (
            "en",
            "Does MICHAL-LAPTOP use WPA3?",
            "And its signal?",
            "What about PMF?",
            "Does my Wi-Fi use WPA3?",
        ),
    ],
)
async def test_named_wifi_followups_recheck_device_and_do_not_use_ap_policy(
    monkeypatch, language, named, signal, pmf, access_point
):
    from dataclasses import replace

    from api.admin.voice import assistant_session, device_observations
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    mac = "02:00:00:00:00:09"
    device = {"id": "laptop", "name": "MICHAL-LAPTOP", "mac": mac}
    inventory = Inventory(devices=[device])
    wifi_link = AsyncMock(return_value={"success": True, "message": "station signal"})
    wifi_security = AsyncMock(return_value={"success": True, "message": "station PMF"})
    status = AsyncMock(
        side_effect=lambda operation, language, **kwargs: ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )
    )
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "read_status", status)
    monkeypatch.setattr(device_observations, "describe_device_wifi", wifi_link)
    monkeypatch.setattr(
        device_observations, "describe_device_wifi_security", wifi_security
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    user = SimpleNamespace(username="named-wifi-followups")

    def request(proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "client": ("192.0.2.9", 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "named-wifi-followups",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )

    async def ask(prompt, *, conversation=identifier, proof="first"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request(proof),
            user,
        )

    async with voice._voice_job:
        assert (await ask(signal))["needs_clarification"]
        assert (await ask(named))["message"] == "station PMF"
        assert (await ask(signal))["message"] == "station signal"
        assert (await ask(pmf))["message"] == "station PMF"
        assert (await ask(pmf, conversation=uuid4()))["needs_clarification"]
        assert (await ask(pmf, proof="second"))["needs_clarification"]
        status.assert_not_awaited()

        assert (await ask(access_point))["message"] == "get_wifi_security"
        assert (await ask(pmf))["message"] == "get_wifi_pmf"
        assert (await ask(signal))["needs_clarification"]

        assert (await ask(named))["success"]
        inventory.devices[:] = [{**device, "mac": "02:00:00:00:00:12"}]
        assert (await ask(signal))["needs_clarification"]
        inventory.devices[:] = [device]

        assert (await ask(named))["success"]
        scoped_id = await voice.scoped_conversation_id(
            request("first"), user, identifier
        )
        state = assistant_session.conversation(user.username, scoped_id)
        context = state.device_diagnostic_request
        assert context is not None
        state.device_diagnostic_request = replace(
            context,
            asked_at=context.asked_at
            - assistant_session._DEVICE_DIAGNOSTIC_TTL_SECONDS,
        )
        assert (await ask(signal))["needs_clarification"]

        assert (await ask(named))["success"]
        assert (await ask("What is the WAN IP?"))["message"] == "get_wan_address"
        assert (await ask(pmf))["needs_clarification"]

    wifi_link.assert_awaited_once_with("MICHAL-LAPTOP", mac, language)
    assert wifi_security.await_count == 5


@pytest.mark.parametrize(
    ("language", "initial", "followup"),
    [
        (
            "pl",
            "Czy MICHAL-LAPTOP może połączyć się z 8.8.8.8 na porcie TCP 443?",
            "A UDP?",
        ),
        ("en", "Can MICHAL-LAPTOP reach 8.8.8.8 on TCP port 443?", "What about UDP?"),
    ],
)
async def test_destination_protocol_followup_uses_only_current_device_and_endpoint(
    monkeypatch, language, initial, followup
):
    from api.admin.voice import assistant_session, device_access
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    mac = "02:00:00:00:00:09"
    device = {"id": "laptop", "name": "MICHAL-LAPTOP", "mac": mac}
    inventory = Inventory(devices=[device])
    reader = AsyncMock(
        return_value={
            "success": True,
            "message": "OK",
            "data": {"destination": "8.8.8.8", "port": 443},
        }
    )
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(
        assistant_session,
        "read_status",
        AsyncMock(
            return_value=ExecutionResult(
                success=True, action="get_wan_address", message="WAN", speech_text="WAN"
            )
        ),
    )
    monkeypatch.setattr(device_access, "device_internet_destination_snapshot", reader)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    identifier = uuid4()

    async def ask(prompt, *, conversation=identifier, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            SimpleNamespace(username=username),
        )

    async with voice._voice_job:
        assert (await ask(initial))["success"]
        reader.assert_awaited_with(
            "MICHAL-LAPTOP", mac, "8.8.8.8", 443, language, protocol="tcp"
        )
        assert (await ask(followup))["success"]
        reader.assert_awaited_with(
            "MICHAL-LAPTOP", mac, "8.8.8.8", 443, language, protocol="udp"
        )
        assert (await ask(followup, conversation=uuid4()))["needs_clarification"]
        assert (await ask(followup, username="another-admin"))["needs_clarification"]
        assert (await ask("Jaki jest adres WAN?"))["success"]
        assert (await ask(followup))["needs_clarification"]
        assert (await ask(initial))["success"]
        inventory.devices[:] = [{**device, "mac": "02:00:00:00:00:12"}]
        assert (await ask(followup))["needs_clarification"]
    assert reader.await_count == 3
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "initial", "observed", "preview", "missing"),
    [
        (
            "pl",
            "Dlaczego MICHAL-LAPTOP nie ma internetu?",
            "A DNS dla Example.ORG?",
            "A czy filtr DNS blokuje tę domenę?",
            "Podaj jedną nazwę domeny",
        ),
        (
            "en",
            "Why can't MICHAL-LAPTOP connect to the internet?",
            "And did DNS block example.org?",
            "And would that domain be blocked?",
            "Specify one domain name",
        ),
    ],
)
async def test_device_diagnostic_domain_followups_keep_policy_and_observation_distinct(
    monkeypatch, language, initial, observed, preview, missing
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.voice import (
        assistant_session,
        device_dns,
        device_internet_diagnostics,
        dns_preview,
    )
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    mac = "02:00:00:00:00:09"
    device = {"id": "laptop", "name": "MICHAL-LAPTOP", "mac": mac}
    inventory = Inventory(devices=[device])
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    initial_reader = AsyncMock(return_value={"success": True, "message": "diagnosis"})
    observed_reader = AsyncMock(
        return_value={
            "success": False,
            "message": "no record",
            "data": {"status": "no_record"},
        }
    )
    preview_reader = AsyncMock(
        return_value={"success": True, "message": "configured preview"}
    )
    monkeypatch.setattr(
        device_internet_diagnostics,
        "device_internet_diagnostics_snapshot",
        initial_reader,
    )
    monkeypatch.setattr(device_dns, "named_device_dns_observation", observed_reader)
    monkeypatch.setattr(dns_preview, "named_dns_preview", preview_reader)
    monkeypatch.setattr(
        assistant_session,
        "read_status",
        AsyncMock(
            return_value=ExecutionResult(
                success=True, action="get_wan_address", message="WAN", speech_text="WAN"
            )
        ),
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    identifier = uuid4()
    user, request = _fixture_admin_request(sid="pending-dns-domain")
    _, other_login = _fixture_admin_request(sid="pending-dns-domain")
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    cause = "Czy to przez DNS?" if language == "pl" else "Is DNS the cause?"

    async def ask(prompt, *, conversation=identifier):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            user,
        )

    async with voice._voice_job:
        assert (await ask(initial))["success"]
        response = await ask(preview)
        assert response["needs_clarification"] and missing in response["message"]
        for owner in (
            await voice.scoped_conversation_id(other_login, user, identifier),
            await voice.scoped_conversation_id(request, user, uuid4()),
        ):
            assert (
                assistant_session.direct_request("example.org", user.username, owner)
                is None
            )
        assert (await ask("Example.ORG."))["message"] == "configured preview"
        preview_reader.assert_awaited_once_with(
            "MICHAL-LAPTOP", mac, "example.org", language
        )
        observed_reader.assert_not_awaited()

        assert (await ask(initial))["success"]
        assert (await ask("A DNS dla *.example.org?"))["needs_clarification"]
        assert (await ask("Example.ORG."))["message"] == "no record"
        observed_reader.assert_awaited_once_with(
            "MICHAL-LAPTOP", mac, "example.org", language
        )
        assert (await ask(observed))["message"] == "no record"
        assert (await ask("Why did DNS block that domain?"))["message"] == "no record"
        assert (await ask(preview))["message"] == "configured preview"
        assert (await ask(cause))["message"] == "no record"
        assert (await ask("Would that domain be blocked?"))[
            "message"
        ] == "configured preview"
        assert (await ask(preview, conversation=uuid4()))["needs_clarification"]
        assert (await ask("Jaki jest adres WAN?"))["success"]
        assert (await ask(cause))["needs_clarification"]
        assert (await ask(preview))["needs_clarification"]
        assert (await ask(initial))["success"]
        assert (await ask(preview))["needs_clarification"]
        inventory.devices[:] = [{**device, "mac": "02:00:00:00:00:12"}]
        assert (await ask("example.org"))["needs_clarification"]

    assert observed_reader.await_count == 4
    observed_reader.assert_awaited_with("MICHAL-LAPTOP", mac, "example.org", language)
    assert preview_reader.await_count == 3
    preview_reader.assert_awaited_with("MICHAL-LAPTOP", mac, "example.org", language)
    maintenance.foreground_started.assert_not_awaited()


async def test_conditional_dns_followups_keep_their_device_and_conversation(
    monkeypatch,
):
    from api.admin.voice import assistant_session, device_dns
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    address = "02:00:00:00:00:09"
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(
            return_value=Inventory(
                devices=[{"id": "laptop", "name": "Laptop", "mac": address}]
            )
        ),
    )
    named_reader = AsyncMock(
        return_value={
            "success": True,
            "message": "named",
            "data": {"domain": "example.org"},
        }
    )
    own_reader = AsyncMock(
        side_effect=lambda operation, *_args, **_kwargs: ExecutionResult(
            success=True,
            action=operation,
            message="current",
            speech_text="current",
            details={"domain": "example.net"},
        )
    )
    monkeypatch.setattr(device_dns, "named_device_dns_observation", named_reader)
    monkeypatch.setattr(assistant_session, "read_status", own_reader)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "en")
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    conversation = uuid4()
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async def ask(prompt, identifier=conversation, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            SimpleNamespace(username=username),
        )

    async with voice._voice_job:
        assert (await ask("Did the router block example.org on device Laptop?"))[
            "success"
        ]
        assert (await ask("Was it a conditional rule?"))["message"] == "named"
        named_reader.assert_awaited_with(
            "Laptop", address, "example.org", "en", conditional=True
        )
        assert (await ask("Was it a conditional rule?", uuid4()))["needs_clarification"]
        assert (await ask("Was it a conditional rule?", username="another-admin"))[
            "needs_clarification"
        ]
        assert (await ask("Did a conditional DNS rule block example.net?"))[
            "message"
        ] == "current"
        assert (await ask("Was it a conditional rule?"))["message"] == "current"
        assert own_reader.await_args.args[:2] == (
            "get_client_dns_conditional_decision",
            "en",
        )
        assert own_reader.await_args.kwargs["target"] == "example.net"
        await ask("What is the WAN IP?")
        assert (await ask("Was it a conditional rule?"))["needs_clarification"]


@pytest.mark.parametrize(
    ("language", "initial", "action", "success", "data", "followup", "phrase"),
    [
        (
            "pl",
            "Czy były nieudane logowania?",
            "get_sign_in_audit",
            True,
            {"failed": 1, "observation_complete": False},
            "Czy to włamanie?",
            "Ten odczyt był częściowy",
        ),
        (
            "en",
            "When was the last failed login?",
            "get_sign_in_audit",
            True,
            {"failed": 0, "observation_complete": True},
            "Does that mean I was hacked?",
            "found no failed sign-ins",
        ),
        (
            "en",
            "Were there any failed SSH sign-ins in the last 24 hours?",
            "get_ssh_sign_in_audit",
            True,
            {"failed": 2, "observation_complete": True},
            "Does that mean I was hacked?",
            "found failed SSH sign-ins",
        ),
        (
            "pl",
            "Czy ktoś podał błędny PIN certyfikatu?",
            "get_certificate_pin_audit",
            True,
            {"rejected": 2, "observation_complete": False},
            "Czy to włamanie?",
            "znaleziono odrzucenia PIN-u certyfikatu",
        ),
        (
            "en",
            "When was the last certificate PIN rejection?",
            "get_certificate_pin_audit",
            True,
            {"rejected": 0, "observation_complete": True},
            "Does that mean I was hacked?",
            "found no recorded certificate PIN rejections",
        ),
        (
            "pl",
            "Pokaż najnowszy otwarty alert anomalii",
            "get_latest_anomaly_alert",
            False,
            {},
            "A czy to atak?",
            "odczyt alertów anomalii był niedostępny",
        ),
        (
            "en",
            "Show the latest open anomaly alert",
            "get_latest_anomaly_alert",
            True,
            {"alert": {"type": "network_anomaly"}, "observation_complete": True},
            "Is that an attack?",
            "found an open anomaly alert",
        ),
        (
            "en",
            "Show the latest open anomaly alert",
            "get_latest_anomaly_alert",
            True,
            {"alert": None, "observation_complete": True},
            "Is that a security incident?",
            "found no open anomaly alert",
        ),
        (
            "pl",
            "Czy są krytyczne alerty bezpieczeństwa?",
            "get_security_anomaly_alerts",
            True,
            {"active_security_alerts": 2, "severity": "critical"},
            "Czy to znaczy, że ktoś się włamał?",
            "alertów bezpieczeństwa z detektora anomalii o ważności „krytyczne” dał wynik 2",
        ),
        (
            "en",
            "How many high anomaly alerts are open?",
            "get_anomaly_alerts",
            True,
            {"active_alerts": 0, "severity": "high"},
            "Does this mean someone broke in?",
            "open anomaly alerts at high severity was 0",
        ),
        (
            "en",
            "Are there any open security anomaly alerts?",
            "get_security_anomaly_alerts",
            False,
            {},
            "Is that an attack?",
            "count of open security anomaly alerts was unavailable",
        ),
    ],
)
async def test_incident_followup_is_scoped_to_recent_security_status(
    monkeypatch,
    language,
    initial,
    action,
    success,
    data,
    followup,
    phrase,
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    clock = [1000.0]
    monkeypatch.setattr(
        assistant_session, "time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    reader = AsyncMock(
        return_value=ExecutionResult(
            action=action,
            success=success,
            details=data,
            message="Status evidence",
            speech_text="Status evidence",
        )
    )
    monkeypatch.setattr(assistant_session, "read_status", reader)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    identifier = uuid4()

    async def ask(prompt, conversation=identifier, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            SimpleNamespace(username=username),
        )

    async with voice._voice_job:
        assert (await ask(initial))["success"] is success
        reply = await ask(followup)
        assert reply["success"] and phrase in reply["message"]
        assert reply["speech_text"] == reply["message"]
        assert reply["details"]["sources"]
        if action in {
            "get_latest_anomaly_alert",
            "get_anomaly_alerts",
            "get_security_anomaly_alerts",
        }:
            assert (
                reply["details"]["navigation"]["path"]
                == "/admin/anomaly#anomaly-alerts-label"
            )
            assert (
                "A compromise remains unconfirmed."
                if language == "en"
                else "Włamanie pozostaje niepotwierdzone."
            ) in reply["message"]
        assert not reply.get("confirmation_token")
        assert "Status evidence" not in reply["message"]
        assert (await ask(followup, uuid4()))["needs_clarification"]
        assert (await ask(followup, username="second-admin"))["needs_clarification"]
        clock[0] += 299
        assert (await ask(followup))["success"]
        clock[0] += 1
        assert (await ask(followup))["needs_clarification"]

    reader.assert_awaited_once()
    assistant_session.load_inventory.assert_not_awaited()


async def test_incident_read_finishing_after_wan_cannot_restore_previous_topic(
    monkeypatch,
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    started, release = asyncio.Event(), asyncio.Event()

    async def read(operation, language, **kwargs):
        data = {"wan_ip": "100.64.1.2"}
        if operation == "get_sign_in_audit":
            started.set()
            await release.wait()
            data = {"failed": 1, "observation_complete": True}
        return ExecutionResult(
            action=operation,
            success=True,
            details=data,
            message="Status",
            speech_text="Status",
        )

    monkeypatch.setattr(assistant_session, "read_status", read)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    user = SimpleNamespace(username="admin")
    pending = asyncio.create_task(
        assistant_session.plan_status(
            "Czy były nieudane logowania?",
            identifier,
            user,
            "pl",
            operation="get_sign_in_audit",
        )
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        await assistant_session.plan_status(
            "Jaki jest adres WAN?",
            identifier,
            user,
            "pl",
            operation="get_wan_address",
        )
    finally:
        release.set()
        await pending

    reply = assistant_session.informational_reply(
        "Czy to włamanie?", user.username, identifier, "pl"
    )
    assert reply["needs_clarification"]


@pytest.mark.parametrize(
    ("prompt", "kind", "category"),
    [
        ("Ostatnie logowania konta Ola", "user", "sign_in"),
        ("Show sign-in history for account Ola", "user", "sign_in"),
        ("Pokaż historię konta Ola", "user", None),
        ("Co ostatnio zmieniło się w strefie Goście?", "zone", None),
        ("Show recent security events in the zone Guest", "zone", "security"),
        ("What changed recently in the zone Guest?", "zone", None),
    ],
)
async def test_named_account_and_zone_history_bypass_busy_model(
    monkeypatch, prompt, kind, category
):
    from api.admin.voice import assistant_session, entity_history
    from api.admin.voice.assistant_context import Inventory

    async def load_accounts(inventory, operations):
        if "list_users" in operations:
            inventory.users = [{"id": "ola", "name": "Ola"}]

    load_zones = AsyncMock(
        return_value=Inventory(zones=[{"id": "guest", "name": "Goście"}])
    )
    full_inventory = AsyncMock()
    reader = AsyncMock(
        return_value={"success": True, "message": "Odczytano", "data": {}}
    )
    monkeypatch.setattr(assistant_session, "load_inventory", full_inventory)
    monkeypatch.setattr(assistant_session, "load_zone_inventory", load_zones)
    monkeypatch.setattr(assistant_session, "complete_read_inventory", load_accounts)
    monkeypatch.setattr(entity_history, "entity_history_snapshot", reader)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    if kind == "zone":
        reader.assert_awaited_once_with("zone", "Goście", "guest", category, "pl")
        load_zones.assert_awaited_once()
    else:
        reader.assert_awaited_once_with("user", "Ola", "ola", category, "pl")
        load_zones.assert_not_awaited()
    full_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.parametrize(
    "followup",
    ["Z adresu 2001:0db8:20::9", "Use source 2001:db8:20::9", "2001:db8:20::9"],
)
@pytest.mark.parametrize("with_selectors", [False, True])
async def test_ipv6_source_followup_rechecks_the_current_device_and_neighbour(
    monkeypatch, followup, with_selectors
):
    from ipaddress import IPv6Address

    from api.admin.voice import assistant_session, device_routing
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.assistant_models import RouteLookupSelectors

    source = IPv6Address("2001:db8:20::9")
    other_source = IPv6Address("2001:db8:20::a")
    destination = IPv6Address("2001:db8:30::1")
    mac = "02:00:00:00:00:09"
    inventory = Inventory(devices=[{"id": "laptop", "name": "Laptop", "mac": mac}])
    load = AsyncMock(return_value=inventory)
    evidence = AsyncMock(return_value={source: "br-lan", other_source: "br-lan"})
    kernel = AsyncMock(return_value={"route_type": "unicast", "gateway": "fe80::1"})
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    monkeypatch.setattr(device_routing, "_device_ipv6_ingresses", evidence)
    monkeypatch.setattr(device_routing, "read_kernel_route", kernel)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    identifier = uuid4()

    async def ask(prompt, *, conversation_id=identifier, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id),
            request,
            SimpleNamespace(username=username),
        )

    async with voice._voice_job:
        prompt = "Trasa z Laptop do 2001:db8:30::1"
        if with_selectors:
            prompt += " z oznaczeniem 0x20 TCP 443"
        question = await ask(prompt)
        assert question["needs_clarification"] and not question["success"]
        kernel.assert_not_awaited()
        assert (await ask("Użyj adresu 2001:db8:20::9", conversation_id=uuid4()))[
            "needs_clarification"
        ]
        assert (await ask("Użyj adresu 2001:db8:20::9", username="other-admin"))[
            "needs_clarification"
        ]
        inventory.devices[0]["name"] = "Laptop po zmianie nazwy"
        evidence.return_value = {source: "br-new", other_source: "br-new"}
        answer = await ask(followup)
        assert answer["success"] and "Laptop po zmianie nazwy" in answer["message"]
        assert (await ask("Użyj adresu 2001:db8:20::9"))["needs_clarification"]

    assert load.await_count == 2 and evidence.await_count == 2
    selectors = (
        RouteLookupSelectors(mark=32, protocol="tcp", destination_port=443)
        if with_selectors
        else None
    )
    kernel.assert_awaited_once_with(
        destination, ingress=(source, "br-new"), selectors=selectors
    )
    maintenance.foreground_started.assert_not_awaited()


async def test_slow_ipv6_route_preview_cannot_reopen_source_context_after_wan(
    monkeypatch,
):
    from api.admin.voice import assistant_session, device_routing
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    started, release = asyncio.Event(), asyncio.Event()

    async def preview(*_args, **_kwargs):
        started.set()
        await release.wait()
        return {
            "success": False,
            "message": "Wybierz adres",
            "data": {"source_choices": ["2001:db8:20::9", "2001:db8:20::a"]},
        }

    monkeypatch.setattr(device_routing, "device_route_preview", preview)
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(
            return_value=Inventory(
                devices=[{"id": "laptop", "name": "Laptop", "mac": "02:00:00:00:00:09"}]
            )
        ),
    )
    monkeypatch.setattr(
        assistant_session,
        "read_status",
        AsyncMock(
            return_value=ExecutionResult(
                action="get_wan_address", success=True, message="WAN", speech_text="WAN"
            )
        ),
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    user = SimpleNamespace(username="admin")
    pending = asyncio.create_task(
        assistant_session.plan(
            None, "Trasa z Laptop do 2001:db8:30::1", identifier, None, user, "pl"
        )
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        await assistant_session.plan_status(
            "Jaki jest adres WAN?", identifier, user, "pl", operation="get_wan_address"
        )
    finally:
        release.set()
        await pending

    reply = assistant_session.informational_reply(
        "Z adresu 2001:db8:20::9", user.username, identifier, "pl"
    )
    assert reply["needs_clarification"]


@pytest.mark.parametrize(
    "invalidate", ["expired", "replaced_device", "different_topic"]
)
async def test_ipv6_source_followup_checks_staleness_before_reading_again(
    monkeypatch, invalidate
):
    from api.admin.voice import assistant_session, device_routing
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    clock = [1000.0]
    monkeypatch.setattr(
        assistant_session, "time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    inventory = Inventory(
        devices=[{"id": "laptop", "name": "Laptop", "mac": "02:00:00:00:00:09"}]
    )
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    preview = AsyncMock(
        return_value={
            "success": False,
            "message": "Wybierz adres",
            "data": {"source_choices": ["2001:db8:20::9", "2001:db8:20::a"]},
        }
    )
    monkeypatch.setattr(device_routing, "device_route_preview", preview)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    user = SimpleNamespace(username="admin")
    await assistant_session.plan(
        None, "Trasa z Laptop do 2001:db8:30::1", identifier, None, user, "pl"
    )
    followup = "Z adresu 2001:db8:20::9"
    parsed = assistant_session.direct_request(followup, user.username, identifier)
    assert parsed is not None
    if invalidate == "expired":
        clock[0] += 300
    elif invalidate == "replaced_device":
        inventory.devices[0]["mac"] = "02:00:00:00:00:ab"
    else:
        monkeypatch.setattr(
            assistant_session,
            "read_status",
            AsyncMock(
                return_value=ExecutionResult(
                    action="get_wan_address",
                    success=True,
                    message="WAN",
                    speech_text="WAN",
                )
            ),
        )
        await assistant_session.plan_status(
            "Jaki jest adres WAN?", identifier, user, "pl", operation="get_wan_address"
        )

    answer = await assistant_session.plan(
        None, followup, identifier, None, user, "pl", direct=parsed
    )

    assert answer["needs_clarification"] and not answer["success"]
    preview.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt,target",
    [
        ("Sprawdź port 3 na przełączniku Core", "Core"),
        ("Is port 3 on the switch up?", None),
    ],
)
async def test_managed_switch_port_runs_without_model_or_device_inventory(
    monkeypatch, prompt, target
):
    from api.admin.voice import assistant_session, switch_port_status
    from api.admin.voice.dispatcher import ExecutionResult

    read = AsyncMock(
        return_value=ExecutionResult(
            action="get_managed_switch_port",
            success=True,
            message="OK",
            speech_text="OK",
        )
    )
    monkeypatch.setattr(switch_port_status, "managed_switch_port_snapshot", read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    read.assert_awaited_once_with("pl", target, 3)
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt, operation, reader, target",
    [
        (
            "Czy most br-lan działa?",
            "get_bridge_health",
            "named_bridge_snapshot",
            "br-lan",
        ),
        (
            "Show interfaces on bridge br-lan",
            "get_bridge_health",
            "named_bridge_snapshot",
            "br-lan",
        ),
        (
            "Jaka jest wersja pakietu openssl?",
            "get_installed_software",
            "software_inventory_snapshot",
            "openssl",
        ),
        (
            "Which version of openssl is installed?",
            "get_installed_software",
            "software_inventory_snapshot",
            "openssl",
        ),
    ],
)
async def test_named_system_reads_skip_model_and_device_inventory(
    monkeypatch, prompt, operation, reader, target
):
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    read = AsyncMock(
        return_value=ExecutionResult(
            action=operation, success=True, message="OK", speech_text="OK"
        )
    )
    monkeypatch.setattr(status_reads, reader, read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    read.assert_awaited_once_with("pl", target)
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt,target,vlan_id",
    [
        ("Jakie VLAN-y ma port eth2?", "eth2", None),
        ("Show wired port VLANs", None, None),
        ("Czy VLAN 42 jest aktywny na eth2?", "eth2", 42),
        ("Is VLAN 42 active on port eth2?", "eth2", 42),
    ],
)
async def test_port_vlan_questions_skip_model_and_device_inventory(
    monkeypatch, prompt, target, vlan_id
):
    from api.admin.voice import assistant_session, connectivity_status
    from api.admin.voice.dispatcher import ExecutionResult

    read = AsyncMock(
        return_value=ExecutionResult(
            action="get_port_vlan", success=True, message="OK", speech_text="OK"
        )
    )
    monkeypatch.setattr(connectivity_status, "port_vlan_snapshot", read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            SimpleNamespace(username="admin"),
        )

    assert result["success"]
    read.assert_awaited_once_with("pl", target, vlan_id=vlan_id)
    assistant_session.load_inventory.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
async def test_forwarding_followup_is_scoped_to_last_topic_and_session(monkeypatch):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    read = AsyncMock(
        return_value=ExecutionResult(
            action="get_port_forwarding_status",
            success=True,
            message="OK",
            speech_text="OK",
        )
    )
    monkeypatch.setattr(assistant_session, "read_status", read)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    identifier = uuid4()
    user = SimpleNamespace(username="admin")

    async def ask(prompt):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            user,
        )

    followup = "A port 443 TCP?"
    async with voice._voice_job:
        assert (await ask("Jakie mam przekierowania portów WAN?"))["success"]
        assert (await ask(followup))["success"]
        assert read.await_args.kwargs["target"] == "tcp/443"
        assert (
            assistant_session.direct_request(followup, "another-admin", identifier)
            is None
        )
        assert assistant_session.direct_request(followup, "admin", uuid4()) is None

        conversation = assistant_session.conversation("admin", identifier)
        conversation.port_forwarding_at -= 301
        assert assistant_session.direct_request(followup, "admin", identifier) is None
        assert (await ask("Czy TCP 443 jest przekierowany na WAN?"))["success"]
        assert read.await_args.kwargs["target"] == "tcp/443"
        assert (await ask("Jaki jest adres WAN?"))["success"]
        assert read.await_args.args[0] == "get_wan_address"
        assert assistant_session.direct_request(followup, "admin", identifier) is None
    assert read.await_count == 4
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "wan_prompt", ["Adres WAN", "Jaki jest adres WAN", "What is the WAN IP?"]
)
async def test_wan_question_after_client_ip_bypasses_the_busy_model(
    monkeypatch, wan_prompt
):
    from ipaddress import IPv4Address

    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.monitoring import internet_connectivity
    from api.network import netifaces_compat
    from api.network.gateway_detector import gateway_detector

    load = AsyncMock(
        return_value=Inventory(
            devices=[
                {
                    "id": "laptop",
                    "name": "MICHAL-LAPTOP",
                    "ip": "192.0.2.9",
                    "mac": "02:00:00:00:00:09",
                }
            ]
        )
    )
    gateway = AsyncMock(
        return_value=SimpleNamespace(
            wan_interface="wan-old",
            gadnet_wan_ip="100.64.1.99",
            gateway_ip="100.64.1.1",
        )
    )
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "wanv10"
    )
    local = MagicMock(return_value={netifaces_compat.AF_INET: [{"addr": "100.64.1.2"}]})
    monkeypatch.setattr(netifaces_compat, "ifaddresses", local)
    ip = AsyncMock(
        return_value=(
            0,
            b'[{"ifname":"wanv10","addr_info":['
            b'{"family":"inet6","local":"fd00::2","scope":"global"},'
            b'{"family":"inet6","local":"fe80::2","scope":"link"}]}]',
            b"",
        )
    )
    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout", ip
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: "pl")
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(gateway_detector, "get_cached_gateway", gateway)
    external_probe = AsyncMock(return_value=IPv4Address("8.8.8.8"))
    monkeypatch.setattr(internet_connectivity, "observe_external_ipv4", external_probe)
    request = Request(
        {
            "type": "http",
            "headers": [(b"authorization", b"Bearer test")],
            "client": ("192.0.2.9", 1234),
        }
    )
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    async with voice._voice_job:
        own = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Jaki mam adres ip", conversation_id=identifier
            ),
            request,
            user,
        )
        explanation = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Czym różni się adres WAN od publicznego IP?",
                conversation_id=identifier,
            ),
            request,
            user,
        )
        wan = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=wan_prompt, conversation_id=identifier),
            request,
            user,
        )
        wan6 = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Jaki mam adres IPv6 na WAN-ie?", conversation_id=identifier
            ),
            request,
            user,
        )
        public = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Jaki jest publiczny IPv4 na WAN?", conversation_id=identifier
            ),
            request,
            user,
        )
        external_probe.assert_not_awaited()
        external = await voice.plan_assistant_action(
            voice.AssistantRequest(
                prompt="Jaki jest mój publiczny adres IP?", conversation_id=identifier
            ),
            request,
            user,
        )
    assert "192.0.2.9" in own["message"]
    assert "CGNAT" in explanation["message"]
    assert "wanv10" not in explanation["message"]
    assert explanation["details"]["sources"][0]["label"] == "IETF RFC 6598"
    assert wan["success"]
    assert wan["details"]["results"][0]["data"] == {
        "wan_interface": "wanv10",
        "wan_ip": "100.64.1.2",
    }
    assert "MICHAL-LAPTOP" not in wan["message"]
    assert "100.64.1.1" not in wan["message"]
    assert wan6["success"]
    assert wan6["details"]["results"][0]["data"] == {
        "wan_interface": "wanv10",
        "wan_ipv6": ["fd00::2"],
        "wan_link_local_ipv6": ["fe80::2"],
    }
    assert "192.0.2.9" not in wan6["message"]
    ip.assert_awaited_once_with(
        ["ip", "-j", "-6", "address", "show", "dev", "wanv10"],
        timeout=0.8,
        quiet_timeout=True,
    )
    load.assert_awaited_once_with(read_only=True)
    assert public["success"]
    assert public["details"]["results"][0]["data"] == {
        "wan_interface": "wanv10",
        "public_wan_ipv4": [],
        "shared_wan_ipv4": ["100.64.1.2"],
        "egress_ipv4_confirmed": False,
    }
    assert "CGNAT" in public["message"] and "192.0.2.9" not in public["message"]
    assert external["success"]
    assert external["details"]["results"][0]["data"]["egress_ipv4"] == "8.8.8.8"
    external_probe.assert_awaited_once_with()
    assert [args.args for args in local.call_args_list] == [("wanv10",), ("wanv10",)]
    gateway.assert_not_awaited()
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "wan_prompt", "public_prompt", "external_prompt"),
    [
        ("pl", "Jaki jest adres WAN?", "Czy jest publiczny?", "A od strony internetu?"),
        ("en", "What is the WAN IP?", "Is it public?", "And from the internet?"),
    ],
)
async def test_short_wan_visibility_uses_current_evidence(
    monkeypatch, language, wan_prompt, public_prompt, external_prompt
):
    from dataclasses import replace
    from ipaddress import IPv4Address, IPv6Address

    from api.admin.voice import assistant_session, dispatcher
    from api.monitoring import internet_connectivity

    address = IPv4Address("100.64.1.2")
    local = MagicMock(side_effect=lambda: ("wan0", (address,)))
    external = AsyncMock(return_value=IPv4Address("8.8.8.8"))
    external6 = AsyncMock(return_value=IPv6Address("2606:4700:4700::1111"))
    monkeypatch.setattr(dispatcher, "_read_local_wan_ipv4s", local)
    monkeypatch.setattr(internet_connectivity, "observe_external_ipv4", external)
    monkeypatch.setattr(internet_connectivity, "observe_external_ipv6", external6)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    identifier = uuid4()
    user = SimpleNamespace(username="admin")

    def request_for(generation):
        return Request(
            {
                "type": "http",
                "headers": [],
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "username": user.username,
                        "sid": "test-session",
                        "auth_proof_id": generation,
                    }
                },
            }
        )

    async def ask(prompt, *, conversation_id=identifier, generation="first-login"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id),
            request_for(generation),
            user,
        )

    scoped_id = await voice.scoped_conversation_id(
        request_for("first-login"), user, identifier
    )
    state = assistant_session.conversation(user.username, scoped_id)
    now = time.monotonic()
    context = assistant_session._AddressContext("wan", 4, now)
    async with voice._voice_job:
        wan = await ask(wan_prompt)
        assert "100.64.1.2" in wan["message"]
        address = IPv4Address("1.1.1.1")
        public = await ask(public_prompt)
        assert public["details"]["results"][0]["data"]["public_wan_ipv4"] == ["1.1.1.1"]
        external.assert_not_awaited()
        observed = await ask(external_prompt)
        assert observed["details"]["results"][0]["data"]["egress_ipv4"] == "8.8.8.8"

        for ambiguous in (
            replace(context, scope="device"),
            replace(context, gateway=True),
            replace(
                context,
                observed_at=now - assistant_session._ADDRESS_CONTEXT_TTL_SECONDS,
            ),
        ):
            for prompt in (public_prompt, external_prompt):
                state.address_context = ambiguous
                assert (await ask(prompt))["needs_clarification"]
        wan6_context = replace(context, version=6)
        state.address_context = wan6_context
        assert (await ask(public_prompt))["needs_clarification"]
        state.address_context = wan6_context
        assert (await ask(external_prompt, generation="second-login"))[
            "needs_clarification"
        ]
        external6.assert_not_awaited()
        observed6 = await ask(external_prompt)
        assert (
            observed6["details"]["results"][0]["data"]["egress_ipv6"]
            == "2606:4700:4700::1111"
        )
        external6.assert_awaited_once_with()
        state.address_context = context
        assert (await ask(external_prompt, conversation_id=uuid4()))[
            "needs_clarification"
        ]
        assert (await ask(public_prompt, generation="second-login"))[
            "needs_clarification"
        ]

    assert local.call_count == 2
    external.assert_awaited_once_with()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    (
        "language",
        "client_ip",
        "own_ip",
        "followup",
        "gateway",
        "family_switch",
        "explicit_address",
        "wan_op",
        "gateway_op",
        "other_gateway",
    ),
    [
        (
            "pl",
            "192.0.2.9",
            "Moje I P w LAN-ie?",
            "A W A N?",
            "A brama?",
            "A co z IPv6?",
            "A adres IPv4?",
            "get_wan_address",
            "get_wan_ipv4_gateway",
            "get_wan_ipv6_gateway",
        ),
        (
            "en",
            "fd00::9",
            "What is my I P V 6 address?",
            "What about the W A N?",
            "And the gateway?",
            "And IPv4?",
            "What about the IPv6 address?",
            "get_wan_ipv6_address",
            "get_wan_ipv6_gateway",
            "get_wan_ipv4_gateway",
        ),
    ],
)
async def test_short_wan_followups_keep_current_address_family_and_session(
    monkeypatch,
    language,
    client_ip,
    own_ip,
    followup,
    gateway,
    family_switch,
    explicit_address,
    wan_op,
    gateway_op,
    other_gateway,
):
    from dataclasses import replace

    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult
    from api.admin.voice.help_catalog import READ_EXAMPLES

    async def read(operation, language, **kwargs):
        return ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )

    read_status = AsyncMock(side_effect=read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session, "read_status", read_status)
    compound_read = AsyncMock(side_effect=read)
    monkeypatch.setattr(assistant_session.actions, "read_status", compound_read)
    request = Request(
        {
            "type": "http",
            "headers": [(b"authorization", b"Bearer test")],
            "client": (client_ip, 1234),
        }
    )
    identifier = uuid4()

    async def ask(prompt, *, conversation=identifier, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            SimpleNamespace(username=username),
        )

    async with voice._voice_job:
        assert client_ip in (await ask(own_ip))["message"]
        assert (await ask(family_switch))["needs_clarification"]
        assert client_ip in (await ask(own_ip))["message"]
        assert (await ask(followup, conversation=uuid4()))["needs_clarification"]
        assert (await ask(followup, username="other-admin"))["needs_clarification"]
        assert (await ask(followup))["message"] == wan_op
        assert (await ask(family_switch, conversation=uuid4()))["needs_clarification"]
        assert (await ask(gateway))["message"] == gateway_op
        assert (await ask(family_switch))["message"] == other_gateway
        assert (await ask(explicit_address))["message"] == wan_op
        ipv6_reference = "A jego IPv6?" if language == "pl" else "And its IPv6?"
        assert (await ask(ipv6_reference))["message"] == "get_wan_ipv6_address"
        other_address = (
            "get_wan_ipv6_address" if language == "pl" else "get_wan_address"
        )
        assert (await ask(family_switch))["message"] == other_address

        state = assistant_session.conversation("admin", identifier)
        context = state.address_context
        assert context is not None
        state.address_context = replace(
            context,
            observed_at=context.observed_at
            - assistant_session._ADDRESS_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(followup))["needs_clarification"]

        assert (await ask(own_ip))["success"]
        assert (await ask("Router settings"))["message"] == "get_router_configuration"
        assert (await ask(followup))["needs_clarification"]

        index = 0 if language == "pl" else 1
        wan = READ_EXAMPLES[wan_op][index].rstrip("?")
        mtu = READ_EXAMPLES["get_wan_interface_mtu"][index]
        router_settings = READ_EXAMPLES["get_router_configuration"][index]

        reply = await ask(f"{own_ip.rstrip('?')}; {wan}; {mtu}")
        device_result, wan_result, mtu_result = reply["details"]["results"]
        assert client_ip in device_result["message"]
        assert wan_result["message"] == wan_op
        assert mtu_result["message"] == "get_wan_interface_mtu"
        assert (await ask(gateway, conversation=uuid4()))["needs_clarification"]
        assert (await ask(gateway))["message"] == gateway_op

        reply = await ask(f"{wan}; {router_settings}")
        assert reply["success"]
        assert (await ask(gateway))["needs_clarification"]

    assert [call.args[0] for call in compound_read.await_args_list] == [
        wan_op,
        "get_wan_interface_mtu",
        wan_op,
        "get_router_configuration",
    ]
    assert [call.args[0] for call in read_status.await_args_list] == [
        wan_op,
        gateway_op,
        other_gateway,
        wan_op,
        "get_wan_ipv6_address",
        other_address,
        "get_router_configuration",
        gateway_op,
    ]


@pytest.mark.parametrize(
    ("language", "question", "gateway", "clarification"),
    [
        ("pl", "Czy WAN ma IPv4 i IPv6?", "A brama?", "IPv4 czy IPv6"),
        (
            "en",
            "What are my WAN IPv4 and IPv6 addresses?",
            "And the gateway?",
            "IPv4 or IPv6",
        ),
    ],
)
async def test_dual_wan_read_preserves_partial_result_and_clarifies_gateway(
    monkeypatch, language, question, gateway, clarification
):
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    async def read(operation, language, **kwargs):
        return ExecutionResult(
            action=operation,
            success=operation != "get_wan_ipv6_address",
            message=operation,
            speech_text=operation,
        )

    live = AsyncMock(side_effect=read)
    compound = AsyncMock(side_effect=read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session, "read_status", live)
    monkeypatch.setattr(assistant_session.actions, "read_status", compound)
    request = Request({"type": "http", "headers": [], "client": ("192.0.2.9", 1234)})
    identifier = uuid4()

    async def ask(prompt, session=identifier):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=session),
            request,
            SimpleNamespace(username="admin"),
        )

    result = await ask(question)
    assert [row["success"] for row in result["details"]["results"]] == [True, False]
    assert [call.args[0] for call in compound.await_args_list] == [
        "get_wan_address",
        "get_wan_ipv6_address",
    ]
    assert (await ask(gateway, uuid4()))["needs_clarification"]
    reply = await ask(gateway)
    assert reply["needs_clarification"] and clarification in reply["message"]
    live.assert_not_awaited()
    assert (await ask("IPv6"))["message"] == "get_wan_ipv6_gateway"
    assert live.await_args.args[0] == "get_wan_ipv6_gateway"


@pytest.mark.parametrize(
    ("language", "question", "gateway", "both", "both_gateways"),
    [
        ("pl", "Czy WAN ma IPv4 i IPv6?", "A brama?", "Obie", "A obie bramy?"),
        (
            "en",
            "What are my WAN IPv4 and IPv6 addresses?",
            "And the gateway?",
            "Both",
            "And both gateways?",
        ),
    ],
)
async def test_both_wan_gateways_use_only_current_conversation(
    monkeypatch, language, question, gateway, both, both_gateways
):
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    async def read(operation, language, **kwargs):
        return ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )

    compound = AsyncMock(side_effect=read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session.actions, "read_status", compound)
    request = Request({"type": "http", "headers": [], "client": ("192.0.2.9", 1234)})
    identifier = uuid4()

    async def ask(prompt, session=identifier, username="admin"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=session),
            request,
            SimpleNamespace(username=username),
        )

    await ask(question)
    assert (await ask(gateway))["needs_clarification"]
    assert (await ask(both_gateways, uuid4()))["needs_clarification"]
    assert (await ask(both_gateways, username="other-admin"))["needs_clarification"]
    compound.reset_mock()
    for prompt in (both, both_gateways):
        assert (await ask(prompt))["success"]
        assert [call.args[0] for call in compound.await_args_list] == [
            "get_wan_ipv4_gateway",
            "get_wan_ipv6_gateway",
        ]
        compound.reset_mock()
    monkeypatch.setattr(assistant_session, "_ADDRESS_CONTEXT_TTL_SECONDS", 0)
    assert (await ask(both_gateways))["needs_clarification"]
    compound.assert_not_awaited()


@pytest.mark.parametrize(
    (
        "language",
        "wan",
        "gateway",
        "mtu",
        "speed",
        "subnet",
        "dhcp",
        "errors",
        "traffic",
    ),
    [
        (
            "pl",
            "Jaki jest adres WAN?",
            "A brama?",
            "A MTU?",
            "A prędkość łącza?",
            "A maska?",
            "A dzierżawa DHCP?",
            "A błędy pakietów?",
            "A ruch na łączu?",
        ),
        (
            "en",
            "What is the WAN IP?",
            "And the gateway?",
            "What about the MTU?",
            "And the link speed?",
            "And the subnet mask?",
            "And the DHCP lease?",
            "And the packet errors?",
            "And the link traffic?",
        ),
    ],
)
async def test_wan_link_followups_use_scoped_context_with_current_reads(
    monkeypatch, language, wan, gateway, mtu, speed, subnet, dhcp, errors, traffic
):
    from dataclasses import replace

    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    async def read(operation, language, **kwargs):
        return ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )

    read_status = AsyncMock(side_effect=read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session, "read_status", read_status)
    identifier = uuid4()
    user = SimpleNamespace(username="wan-detail")

    def request(proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "client": ("192.0.2.9", 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "wan-detail",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )

    async def ask(prompt, *, conversation=identifier, proof="first"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request(proof),
            user,
        )

    async with voice._voice_job:
        assert (await ask(mtu))["needs_clarification"]
        read_status.assert_not_awaited()
        conversation_id = await voice.scoped_conversation_id(
            request("first"), user, identifier
        )
        state = assistant_session.conversation(user.username, conversation_id)
        assert (await ask("What is the WAN IPv6 address?"))[
            "message"
        ] == "get_wan_ipv6_address"
        context = state.address_context
        assert (await ask(mtu))["message"] == "get_wan_interface_mtu"
        assert state.address_context == context
        assert (await ask(gateway))["message"] == "get_wan_ipv6_gateway"
        assert (await ask(subnet))["needs_clarification"]
        assert (await ask(wan))["message"] == "get_wan_address"
        assert (await ask(mtu, conversation=uuid4()))["needs_clarification"]
        assert (await ask(mtu, proof="second"))["needs_clarification"]
        for prompt, expected in (
            (mtu, "get_wan_interface_mtu"),
            (speed, "get_wan_connection_status"),
            (subnet, "get_wan_ipv4_subnet"),
            (dhcp, "get_wan_dhcp_lease"),
            (errors, "get_wan_packet_status"),
            (traffic, "get_wan_live_traffic"),
            (gateway, "get_wan_ipv4_gateway"),
        ):
            assert (await ask(prompt))["message"] == expected

        assert (await ask("Router settings"))["message"] == "get_router_configuration"
        assert (await ask(mtu))["needs_clarification"]
        assert (await ask(wan))["success"]
        state.address_context = replace(
            state.address_context,
            observed_at=time.monotonic()
            - assistant_session._ADDRESS_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(traffic))["needs_clarification"]


@pytest.mark.parametrize(
    ("language", "security", "channel", "clients", "pmf", "name"),
    [
        (
            "pl",
            "Czy moje Wi-Fi używa WPA3?",
            "A kanał?",
            "Ilu klientów?",
            "A PMF?",
            "A SSID?",
        ),
        (
            "en",
            "Does my Wi-Fi use WPA3?",
            "And the channel?",
            "And how many clients?",
            "What about PMF?",
            "And the SSID?",
        ),
    ],
)
async def test_wifi_followups_refresh_access_point_sources_and_stay_scoped(
    monkeypatch, language, security, channel, clients, pmf, name
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    read_status = AsyncMock(
        side_effect=lambda operation, language, **kwargs: ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session, "read_status", read_status)
    identifier = uuid4()
    user = SimpleNamespace(username="wifi-followups")

    def request(proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "client": ("192.0.2.9", 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "wifi-followups",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )

    async def ask(prompt, *, conversation=identifier, proof="first"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request(proof),
            user,
        )

    async with voice._voice_job:
        assert (await ask(channel))["needs_clarification"]
        read_status.assert_not_awaited()
        assert (await ask(security))["message"] == "get_wifi_security"
        assert (await ask(channel, conversation=uuid4()))["needs_clarification"]
        assert (await ask(channel, proof="second"))["needs_clarification"]
        for prompt, expected in (
            (channel, "get_wifi_radio"),
            (clients, "get_wifi_clients"),
            (clients, "get_wifi_clients"),
            (pmf, "get_wifi_pmf"),
            (name, "get_wifi_status"),
            (
                "A widoczność SSID?" if language == "pl" else "And SSID visibility?",
                "get_wifi_ssid_visibility",
            ),
        ):
            assert (await ask(prompt))["message"] == expected

        assert (await ask("What is the WAN IP?"))["message"] == "get_wan_address"
        assert (await ask(channel))["needs_clarification"]
        assert (await ask("Check guest Wi-Fi client isolation"))[
            "message"
        ] == "get_guest_wifi_policy"
        assert (await ask(clients))["needs_clarification"]

        assert (await ask(security))["success"]
        conversation_id = await voice.scoped_conversation_id(
            request("first"), user, identifier
        )
        state = assistant_session.conversation(user.username, conversation_id)
        state.wifi_seen_at = (
            time.monotonic() - assistant_session._WIFI_CONTEXT_TTL_SECONDS
        )
        assert (await ask(pmf))["needs_clarification"]

    assert [call.args[0] for call in read_status.await_args_list].count(
        "get_wifi_clients"
    ) == 2


@pytest.mark.parametrize(
    ("language", "backup", "size", "offsite", "retention", "wan"),
    [
        (
            "pl",
            "Czy ostatnia kopia zapasowa się udała?",
            "A ile miejsca?",
            "A poza routerem?",
            "A retencja?",
            "Jaki jest adres WAN?",
        ),
        (
            "en",
            "When was the last backup?",
            "And how much space?",
            "What about offsite?",
            "And the retention?",
            "What is the WAN IP?",
        ),
    ],
)
async def test_backup_followups_read_current_sources_within_the_same_session(
    monkeypatch, language, backup, size, offsite, retention, wan
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    async def current_status(operation, language, **kwargs):
        return ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )

    read_status = AsyncMock(side_effect=current_status)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session, "read_status", read_status)
    user = SimpleNamespace(username="backup-followups")
    identifier = uuid4()

    def request(proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "client": ("192.0.2.9", 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "backup-followups",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )

    async def ask(prompt, *, conversation_id=identifier, proof="first"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id),
            request(proof),
            user,
        )

    async with voice._voice_job:
        assert (await ask(size))["needs_clarification"]
        read_status.assert_not_awaited()
        assert (await ask(backup))["message"] == "get_backup_status"
        assert (await ask(size, conversation_id=uuid4()))["needs_clarification"]
        assert (await ask(size, proof="second"))["needs_clarification"]
        assert (await ask(size))["message"] == "get_local_backup_storage"
        assert (await ask(retention))["message"] == "get_local_backup_storage"
        assert (await ask(offsite))["message"] == "get_offsite_backup_status"
        assert (await ask(size))["needs_clarification"]
        assert (await ask(backup))["success"]
        assert (await ask(wan))["message"] == "get_wan_address"
        assert (await ask(offsite))["needs_clarification"]
        assert (await ask(backup))["success"]
        scoped_id = await voice.scoped_conversation_id(
            request("first"), user, identifier
        )
        state = assistant_session.conversation(user.username, scoped_id)
        state.backup_question = (
            "get_backup_status",
            time.monotonic() - assistant_session._BACKUP_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(offsite))["needs_clarification"]
        disk, copies, staging = (
            (
                "Ile miejsca na karcie SD?",
                "A kopie?",
                "A miejsce na zapis ustawień?",
            )
            if language == "pl"
            else (
                "How much free space is left on the SD card?",
                "What about backups?",
                "And boot archive space?",
            )
        )
        assert (await ask(disk))["message"] == "get_router_storage_status"
        assert (await ask(copies, proof="second"))["needs_clarification"]
        assert (await ask(copies))["message"] == "get_local_backup_storage"
        assert (await ask(staging))["message"] == "get_boot_archive_staging"
        assert (await ask(copies))["message"] == "get_local_backup_storage"
        if language == "pl":
            assert (await ask("A miejsce na zapis?"))["needs_clarification"]
            assert (await ask(disk))["success"]
            assert (await ask("A miejsce na zapis?"))[
                "message"
            ] == "get_boot_archive_staging"

    assert [call.args[0] for call in read_status.await_args_list].count(
        "get_local_backup_storage"
    ) == 4


@pytest.mark.parametrize(
    ("language", "opening", "shortfall", "operation"),
    [
        (
            "pl",
            "Dlaczego aktualizacja jest zablokowana?",
            "Ile brakuje?",
            "get_update_outcome",
        ),
        (
            "en",
            "Why is the update blocked?",
            "How much more space do I need?",
            "get_update_outcome",
        ),
        (
            "pl",
            "Czy jest miejsce na zapis konfiguracji?",
            "A ile miejsca brakuje?",
            "get_boot_archive_staging",
        ),
        (
            "en",
            "Is there space to download the update?",
            "How much space is missing?",
            "get_update_download_space",
        ),
    ],
)
async def test_space_followup_reads_the_same_source_again(
    monkeypatch, language, opening, shortfall, operation
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    user, request = _fixture_admin_request(sid="space-followups")
    _, other_login = _fixture_admin_request(sid="space-followups")
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    identifier = uuid4()
    source = AsyncMock(
        side_effect=[
            ExecutionResult(
                action=operation,
                success=True,
                message=message,
                speech_text=message,
                details={"outcome": "apply_space_blocked"},
            )
            for message in ("first", "second", "third")
        ]
    )
    wan = AsyncMock(
        return_value=ExecutionResult(
            action="get_wan_address", success=True, message="WAN", speech_text="WAN"
        )
    )
    monkeypatch.setitem(status_reads._STATUS_READERS, operation, source)
    monkeypatch.setitem(status_reads._STATUS_READERS, "get_wan_address", wan)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())

    async def ask(prompt, *, conversation_id=identifier, client=request):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id),
            client,
            user,
        )

    wan_prompt = "Jaki jest adres WAN?" if language == "pl" else "What is the WAN IP?"
    async with voice._voice_job:
        assert (await ask(shortfall))["needs_clarification"]
        source.assert_not_awaited()
        assert (await ask(opening))["message"] == "first"
        assert (await ask(shortfall, client=other_login))["needs_clarification"]
        assert (await ask(shortfall, conversation_id=uuid4()))["needs_clarification"]
        answer = await ask(shortfall)
        assert answer["message"] == "second" and not answer.get("requires_confirmation")
        assert (await ask(wan_prompt))["message"] == "WAN"
        assert (await ask(shortfall))["needs_clarification"]
        assert (await ask(opening))["message"] == "third"
        scoped_id = await voice.scoped_conversation_id(request, user, identifier)
        context = assistant_session.conversation(user.username, scoped_id)
        context.backup_question = (
            operation,
            time.monotonic() - assistant_session._BACKUP_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(shortfall))["needs_clarification"]

    assert source.await_count == 3


@pytest.mark.parametrize(
    ("interface", "output", "success", "message"),
    [
        (None, b"", True, "has no WAN interface"),
        ("ppp0", b'[{"ifname":"ppp0"}]', True, "No usable IPv6"),
        (
            "ppp0",
            b'[{"ifname":"ppp0","addr_info":['
            b'{"family":"inet6","local":"2001:db8::1","scope":"global"},'
            b'{"family":"inet6","local":"2001:db8::2","scope":"global"},'
            b'{"family":"inet6","local":"2001:db8::3","scope":"global"},'
            b'{"family":"inet6","local":"2001:db8::4","scope":"global"}]}]',
            True,
            "2001:db8::4",
        ),
        (
            "ppp0",
            b'[{"ifname":"ppp0","addr_info":['
            b'{"family":"inet6","local":"fe80::2","scope":"link"},'
            b'{"family":"inet6","local":"fd00::2","scope":"global","tentative":true},'
            b'{"family":"inet6","local":"fd00::3","scope":"global","dadfailed":true},'
            b'{"family":"inet6","local":"fd00::4","scope":"global","valid_life_time":0}]}]',
            True,
            "only link-local",
        ),
        ("ppp0", b'[{"ifname":"br-lan"}]', False, "unavailable"),
        ("ppp0", b"invalid", False, "unavailable"),
    ],
)
async def test_wan_ipv6_uses_only_valid_readings_on_the_resolved_interface(
    monkeypatch, interface, output, success, message
):
    from api.admin.voice.dispatcher import wan_ipv6_snapshot

    read = AsyncMock(return_value=(0, output, b""))
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: interface
    )
    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout", read
    )

    result = await wan_ipv6_snapshot("en")

    assert result.success == success and message in result.message
    if interface is None:
        read.assert_not_awaited()
    assert all(
        f"fd00::{suffix}" not in result.model_dump_json() for suffix in (2, 3, 4)
    )


@pytest.mark.parametrize(
    ("mode", "route", "observed", "expected_route"),
    [
        (
            "routed-pd",
            b'[{"dst":"default","dev":"wanv10"}]',
            {"valid_lan_prefixes": 2},
            True,
        ),
        ("routed-pd", b'[{"dst":"default","type":"unreachable"}]', None, False),
        ("routed-pd", b"[]", {"valid_lan_prefixes": 0}, False),
        (
            "routed-pd",
            b'[{"dst":"default","dev":"wanv10","from":"2001:db8::/64"}]',
            {"valid_lan_prefixes": 2},
            False,
        ),
        ("ula-nat", b'[{"dst":"default","dev":"wanv10"}]', None, True),
        ("off", b"invalid", None, None),
    ],
)
async def test_ipv6_delegation_and_default_route_are_independent(
    monkeypatch, mode, route, observed, expected_route
):
    from api.admin.voice.status_reads import read_status

    read = AsyncMock(return_value=(0, route, b""))
    delegation = MagicMock(return_value=observed)
    monkeypatch.setattr(
        "api.core.config.get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(IPV6_ENABLED=True, IPV6_MODE=mode)
        ),
    )
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "wanv10"
    )
    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout", read
    )
    monkeypatch.setattr("api.network.ipv6_ce.delegation_status", delegation)

    result = await read_status("get_ipv6_delegation_status", "en")

    assert result.success
    assert result.details["delegation"] == observed
    assert result.details["wan_default_ipv6_route"] is expected_route
    if mode == "routed-pd":
        delegation.assert_called_once_with("wanv10")
    else:
        delegation.assert_not_called()
    read.assert_awaited_once_with(
        ["ip", "-j", "-6", "route", "show", "table", "main", "default"],
        timeout=0.8,
        quiet_timeout=True,
    )


@pytest.mark.parametrize(
    "operation",
    ["get_wan_ipv6_address", "get_wan_ipv6_gateway", "get_ipv6_delegation_status"],
)
async def test_ipv6_wan_observations_do_not_survive_an_interface_change(
    monkeypatch, operation
):
    from api.admin.voice.status_reads import read_status

    resolve = MagicMock(side_effect=["ppp0", "ppp1"])
    monkeypatch.setattr("api.core.config.resolve_wan_interface_optional", resolve)
    monkeypatch.setattr(
        "api.core.config.get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(IPV6_ENABLED=True, IPV6_MODE="routed-pd")
        ),
    )
    reading = AsyncMock(
        return_value=(
            0,
            b'[{"ifname":"ppp0","dev":"ppp0","dst":"default",'
            b'"addr_info":[{"family":"inet6","local":"2001:db8::4","scope":"global"}]}]',
            b"",
        )
    )
    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout", reading
    )
    delegation = MagicMock(return_value={"valid_lan_prefixes": 2})
    monkeypatch.setattr("api.network.ipv6_ce.delegation_status", delegation)

    result = await read_status(operation, "en")

    assert "unavailable" in result.message
    if operation == "get_ipv6_delegation_status":
        assert result.success
        assert result.details["wan_interface"] is None
        assert result.details["wan_default_ipv6_route"] is None
        assert result.details["delegation"] is None
    else:
        assert not result.success and result.details == {}
    delegation.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "reported", "cache_read"),
    [
        ("valid", True, True),
        ("stale", False, True),
        ("different_interface", False, True),
        ("interface_changed_during_cache_read", False, True),
        ("future", False, True),
        ("no_address", False, False),
        ("no_interface", False, False),
        ("identity_unavailable", False, False),
    ],
)
async def test_wan_cache_is_a_dated_fallback_for_the_matching_interface(
    monkeypatch,
    case,
    reported,
    cache_read,
):
    from api.admin.voice import dispatcher
    from api.network.gateway_detector import gateway_detector

    age = {"stale": 301, "future": -60}.get(case, 30)
    stamp = datetime.now(UTC) - timedelta(seconds=age)
    gateway = AsyncMock(
        return_value=SimpleNamespace(
            wan_interface="old-wan" if case == "different_interface" else "ppp0",
            gadnet_wan_ip="192.168.10.2",
            detected_at=stamp,
        )
    )
    monkeypatch.setattr(gateway_detector, "get_cached_gateway", gateway)
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional",
        lambda: "ppp1" if case == "interface_changed_during_cache_read" else "ppp0",
    )
    local = MagicMock(
        return_value={
            "no_address": ("ppp0", ()),
            "no_interface": (None, ()),
            "identity_unavailable": (None, None),
        }.get(case, ("ppp0", None))
    )
    monkeypatch.setattr(dispatcher, "_read_local_wan_ipv4s", local)

    result = await dispatcher.wan_address_snapshot("en")

    local.assert_called_once_with()
    assert result.success is reported
    if reported:
        assert result.details["wan_ip"] == "192.168.10.2"
        assert result.details["observed_at"] == stamp.isoformat()
        assert "Last recorded reading" in result.message
    else:
        assert result.details == {}
    if cache_read:
        gateway.assert_awaited_once_with(detect_on_miss=False)
    else:
        gateway.assert_not_awaited()


async def test_live_wan_read_is_discarded_when_interface_changes(monkeypatch):
    from ipaddress import IPv4Address

    from api.admin.voice import dispatcher
    from api.network.gateway_detector import gateway_detector

    resolve = MagicMock(side_effect=["ppp0", "ppp1"])
    monkeypatch.setattr("api.core.config.resolve_wan_interface_optional", resolve)
    reading = MagicMock(return_value=(IPv4Address("192.0.2.2"),))
    monkeypatch.setattr(dispatcher, "_interface_ipv4s", reading)
    gateway = AsyncMock()
    monkeypatch.setattr(gateway_detector, "get_cached_gateway", gateway)

    answer = await dispatcher.wan_address_snapshot("en")

    assert not answer.success
    assert answer.details == {}
    reading.assert_called_once_with("ppp0")
    gateway.assert_not_awaited()


@pytest.mark.parametrize(
    ("prompt", "language"),
    [("Jakie są adresy WAN?", "pl"), ("What are the WAN IPv4 addresses?", "en")],
)
async def test_wan_question_reports_all_ipv4_assignments(monkeypatch, prompt, language):
    from ipaddress import IPv4Address

    from api.admin.voice import assistant_session, dispatcher

    addresses = ["192.0.2.2", "192.0.2.22"]
    monkeypatch.setattr(
        dispatcher,
        "_read_local_wan_ipv4s",
        lambda: ("ppp0", tuple(IPv4Address(address) for address in addresses)),
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    answer = await assistant_session.plan(
        None, prompt, uuid4(), None, SimpleNamespace(username="admin"), language
    )

    assert answer["success"]
    assert all(address in answer["message"] for address in addresses)
    assert answer["details"]["results"][0]["data"] == {
        "wan_interface": "ppp0",
        "wan_ipv4_addresses": addresses,
    }


@pytest.mark.parametrize(
    ("local", "public", "success"),
    [
        (["8.8.4.4", "1.1.1.1", "8.8.4.4", "239.1.2.3"], ["8.8.4.4", "1.1.1.1"], True),
        (["192.168.20.2", "192.0.2.80"], [], True),
        (["169.254.1.2", "127.0.0.8", "invalid"], [], False),
    ],
)
async def test_public_ipv4_uses_current_assignments_and_filters_special_addresses(
    monkeypatch,
    local,
    public,
    success,
):
    from api.admin.voice import dispatcher
    from api.network import netifaces_compat
    from api.network.gateway_detector import gateway_detector

    read_cache = AsyncMock()
    monkeypatch.setattr(gateway_detector, "get_cached_gateway", read_cache)
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "ppp0"
    )
    monkeypatch.setattr(
        netifaces_compat,
        "ifaddresses",
        lambda _: {netifaces_compat.AF_INET: [{"addr": address} for address in local]},
    )
    result = await dispatcher.public_ipv4_snapshot("en")
    assert result.success is success
    if success:
        assert result.details["public_wan_ipv4"] == public
        assert result.details["egress_ipv4_confirmed"] is False
        assert "external services remains unverified" in result.message
    assert "239.1.2.3" not in result.model_dump_json()
    read_cache.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("own_question", "followup", "wan_question", "stalled"),
    [
        ("Jaki mam adres IP?", "A WAN?", "Jaki jest adres WAN?", False),
        ("What is my IP address?", "And WAN?", "What is the WAN address?", True),
    ],
)
async def test_peer_ip_and_wan_remain_available_when_device_inventory_fails(
    monkeypatch, own_question, followup, wan_question, stalled
):
    from ipaddress import IPv4Address

    from api.admin.voice import assistant_session, dispatcher

    cancelled = asyncio.Event()

    async def unavailable_inventory(**_):
        if not stalled:
            raise OSError("Device inventory unavailable")
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    inventory = AsyncMock(side_effect=unavailable_inventory)
    wan = MagicMock(
        side_effect=[
            ("ppp0", (IPv4Address("198.51.100.10"),)),
            ("ppp0", (IPv4Address("198.51.100.20"),)),
        ]
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)
    monkeypatch.setattr(assistant_session, "_REQUEST_ADDRESS_METADATA_TIMEOUT", 0.02)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(dispatcher, "_read_local_wan_ipv4s", wan)
    identifier = uuid4()
    request = Request(
        {
            "type": "http",
            "headers": [(b"authorization", b"Bearer test")],
            "client": ("192.0.2.9", 1234),
        }
    )
    user = SimpleNamespace(username="admin")
    for prompt, expected in (
        (own_question, {"ip": "192.0.2.9", "ip_basis": "request_peer"}),
        (followup, {"wan_interface": "ppp0", "wan_ip": "198.51.100.10"}),
        (wan_question, {"wan_interface": "ppp0", "wan_ip": "198.51.100.20"}),
    ):
        reply = await asyncio.wait_for(
            voice.plan_assistant_action(
                voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
                request,
                user,
            ),
            timeout=1,
        )
        assert reply["success"], reply
        assert reply["details"]["results"][0]["data"] == expected

    inventory.assert_awaited_once_with(read_only=True)
    assert wan.call_count == 2
    assert cancelled.is_set() == stalled


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "wan", "gateway", "link", "followup"),
    [
        (
            "pl",
            "Jaki jest adres WAN?",
            "A brama?",
            "Czy WAN używa DHCP czy PPPoE?",
            "A mój?",
        ),
        (
            "en",
            "What is the WAN IP?",
            "And the gateway?",
            "Is the WAN link up?",
            "And mine?",
        ),
    ],
)
async def test_personal_address_followup_uses_current_peer_and_scoped_topic(
    monkeypatch, language, wan, gateway, link, followup
):
    from dataclasses import replace

    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    async def status(operation, language, **_):
        return ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session, "read_status", status)
    inventory = AsyncMock(return_value=Inventory())
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)
    user = SimpleNamespace(username="address-followup")
    identifier = uuid4()

    def request(peer, proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "client": (peer, 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "peer-address",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )

    async def ask(prompt, *, peer="192.0.2.9", proof="first"):
        return await asyncio.wait_for(
            voice.plan_assistant_action(
                voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
                request(peer, proof),
                user,
            ),
            timeout=1,
        )

    async with voice._voice_job:
        assert (await ask(wan))["message"] == "get_wan_address"
        result = await ask(followup, peer="192.0.2.55")
        assert result["success"] and not result.get("requires_confirmation"), result
        assert result["details"]["results"][0]["data"] == {
            "ip": "192.0.2.55",
            "ip_basis": "request_peer",
        }
        inventory.assert_awaited_once_with(read_only=True)

        assert (await ask(wan))["success"]
        assert (await ask(followup, proof="second"))["needs_clarification"]
        assert (await ask(gateway))["message"] == "get_wan_ipv4_gateway"
        assert (await ask(followup))["needs_clarification"]
        assert (await ask(link))["message"] == "get_wan_connection_status"
        assert (await ask(followup))["needs_clarification"]

        assert (await ask(wan))["success"]
        scoped = await voice.scoped_conversation_id(
            request("192.0.2.9", "first"), user, identifier
        )
        state = assistant_session.conversation(user.username, scoped)
        state.address_context = replace(
            state.address_context,
            observed_at=time.monotonic()
            - assistant_session._ADDRESS_CONTEXT_TTL_SECONDS,
        )
        assert (await ask(followup))["needs_clarification"]
        inventory.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "opening", "followups"),
    [
        (
            "pl",
            "Czy działa DNS?",
            (
                "A DHCP?",
                "A Redis?",
                "A zapora?",
                "A Wi-Fi?",
                "A mosty?",
                "A ruter?",
                "A DNS?",
            ),
        ),
        (
            "en",
            "Is DNS working?",
            (
                "And DHCP?",
                "What about Redis?",
                "And the firewall?",
                "And Wi-Fi?",
                "And the network bridges?",
                "And the router?",
                "And DNS?",
            ),
        ),
    ],
)
async def test_short_service_switches_use_fresh_reads_and_the_same_sign_in(
    monkeypatch, language, opening, followups
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    calls = []

    async def read(operation, language, **_):
        calls.append(operation)
        return ExecutionResult(
            action=operation,
            success=len(calls) > 1,
            message=operation,
            speech_text=operation,
            details={"observation": len(calls)},
        )

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(assistant_session, "read_status", read)
    user = SimpleNamespace(username="service-switch")
    identifier = uuid4()

    def request(proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "client": ("192.0.2.9", 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "service-switch",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )

    async def ask(prompt, *, proof="first", conversation=identifier):
        return await asyncio.wait_for(
            voice.plan_assistant_action(
                voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
                request(proof),
                user,
            ),
            timeout=1,
        )

    async with voice._voice_job:
        assert not (await ask(opening))["success"]
        assert (await ask(followups[0], proof="second"))["needs_clarification"]
        assert (await ask(followups[0], conversation=uuid4()))["needs_clarification"]
        for index, (prompt, operation) in enumerate(
            zip(
                followups,
                (
                    "get_dhcp_runtime",
                    "get_redis_health",
                    "get_firewall_health",
                    "get_wifi_health",
                    "get_bridge_health",
                    "get_router_health",
                    "get_dns_runtime",
                ),
                strict=True,
            ),
            start=2,
        ):
            reply = await ask(prompt)
            assert reply["success"] and not reply.get("requires_confirmation"), reply
            assert reply["message"] == operation
            assert reply["details"]["results"][0]["data"]["observation"] == index

        assert (await ask("What is the WAN IP?"))["success"]
        assert (await ask(followups[0]))["needs_clarification"]
        assert (await ask(opening))["success"]
        scoped = await voice.scoped_conversation_id(request("first"), user, identifier)
        state = assistant_session.conversation(user.username, scoped)
        state.service_health_seen_at = (
            time.monotonic() - assistant_session._SERVICE_HEALTH_TTL_SECONDS
        )
        assert (await ask(followups[-1]))["needs_clarification"]
    assert calls == [
        "get_dns_runtime",
        "get_dhcp_runtime",
        "get_redis_health",
        "get_firewall_health",
        "get_wifi_health",
        "get_bridge_health",
        "get_router_health",
        "get_dns_runtime",
        "get_wan_address",
        "get_dns_runtime",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        ("admin jakie ma urządzenia?", {"phone"}),
        ("mój adres ip", {"laptop"}),
        ("jakie ma strefy i jakie są urzadzenia w nich", {"trusted", "guest"}),
        ("Pokaż strefy; pokaż użytkowników", {"trusted", "guest"}),
    ],
)
async def test_quick_reads_do_not_wait_for_the_model(prompt, expected, monkeypatch):
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.network.zones.manager import zone_manager

    inventory = Inventory(
        devices=[
            {
                "id": "phone",
                "name": "Telefon",
                "owner": "admin",
                "ip": "192.0.2.8",
                "mac": "02:00:00:00:00:08",
                "zone": "trusted",
            },
            {
                "id": "laptop",
                "name": "Laptop",
                "owner": "member",
                "ip": "192.0.2.9",
                "mac": "02:00:00:00:00:09",
                "zone": "trusted",
            },
        ],
        zones=[
            {"id": "trusted", "name": "Zaufana"},
            {"id": "guest", "name": "Gościnna"},
        ],
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(maintenance, "foreground_started", AsyncMock())
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(
        zone_manager,
        "list_primary_zone_definitions",
        AsyncMock(
            return_value=[
                SimpleNamespace(zone_id=row["id"], zone_name=row["name"])
                for row in inventory.zones
            ]
        ),
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request(
        {
            "type": "http",
            "headers": [(b"authorization", b"Bearer test")],
            "client": ("192.0.2.9", 1234),
        }
    )
    payload = voice.AssistantRequest(prompt=prompt, conversation_id=uuid4())
    async with voice._voice_job:
        result = await voice.plan_assistant_action(
            payload, request, SimpleNamespace(username="admin")
        )
    assert result["success"]
    if ";" in prompt:
        assert len(result["details"]["results"]) == 2
    data = result["details"]["results"][0]["data"]
    assert {
        row["id"] for row in (data if isinstance(data, list) else [data])
    } == expected
    maintenance.foreground_started.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "status"),
    [(TimeoutError("private detail"), 504), (RuntimeError("private detail"), 503)],
)
async def test_assistant_runtime_failures_return_retryable_status(
    error, status, monkeypatch
):
    from api.admin.voice import assistant_session

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_keep_in_memory", lambda: False)
    monkeypatch.setattr(voice._engine, "unload_model", MagicMock())
    monkeypatch.setattr(assistant_session, "plan", AsyncMock(side_effect=error))
    monkeypatch.setattr(presence, "_panels", {})
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    payload = voice.AssistantRequest(prompt="test", conversation_id=uuid4())
    with pytest.raises(HTTPException) as failure:
        await voice.plan_assistant_action(
            payload, request, SimpleNamespace(username="admin")
        )
    assert failure.value.status_code == status
    assert "private detail" not in str(failure.value.detail)
    voice._engine.unload_model.assert_called_once()
    assert presence.active_count() == 1
    assert not voice._voice_job.locked()


@pytest.mark.asyncio
async def test_speech_failure_preserves_completed_text_reply(monkeypatch):
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: True)
    monkeypatch.setattr(
        voice.piper_tts,
        "synthesize_base64",
        MagicMock(side_effect=RuntimeError("speech")),
    )
    result = await voice._assistant_reply(
        {"success": True, "message": "Done"},
        "",
        SimpleNamespace(username="admin"),
        language="en",
    )
    assert result["success"] is True
    assert result["message"] == "Done"
    assert not result.get("audio_base64")


@pytest.mark.asyncio
async def test_confirmation_plan_does_not_wait_for_unused_speech(monkeypatch):
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: True)
    synthesize = MagicMock()
    monkeypatch.setattr(voice.piper_tts, "synthesize_base64", synthesize)
    result = await voice._assistant_reply(
        {"success": True, "message": "Confirm", "requires_confirmation": True},
        "",
        SimpleNamespace(username="admin"),
        language="en",
    )
    assert result["requires_confirmation"] is True
    assert result["voice_feedback"] is True
    assert not result.get("audio_base64")
    synthesize.assert_not_called()


@pytest.mark.parametrize(
    ("language", "wan", "status", "restart", "modify"),
    [
        (
            "pl",
            "Jaki jest adres WAN",
            "Czy po aktualizacji potrzebny jest restart?",
            "Zrestartuj router",
            "Wyłącz konto Ania",
        ),
        (
            "en",
            "What is the WAN IP",
            "Does the router need a reboot after the update?",
            "Reboot the router",
            "Disable account Ania",
        ),
    ],
)
async def test_protected_compound_request_respects_critical_guard_and_write_lock(
    monkeypatch, language, wan, status, restart, modify
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    def result(operation, language, **kwargs):
        return ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )

    reader = AsyncMock(side_effect=result)
    audit = AsyncMock()
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session.actions, "read_status", reader)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", audit)
    monkeypatch.setattr(
        voice._engine,
        "interpret_routine",
        MagicMock(
            side_effect=AssertionError(
                "Protected compound request must bypass the model"
            )
        ),
    )
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    user = SimpleNamespace(username="admin")

    async def ask(prompt):
        payload = voice.AssistantRequest(prompt=prompt, conversation_id=uuid4())
        return await voice.plan_assistant_action(payload, request, user)

    expected = ["get_wan_address", "get_update_reboot_status"]
    conjunction = "i" if language == "pl" else "and"
    async with voice._voice_job:
        for prompt, operations in (
            (f"{wan}; {status}", expected),
            (f"{status.rstrip('?')} {conjunction} {wan}?", expected[::-1]),
        ):
            reader.reset_mock()
            reply = await ask(prompt)
            assert reply["success"] and not reply.get("confirmation_token")
            assert [call.args[0] for call in reader.await_args_list] == operations

        for prompt in (
            f"{wan}; {restart}",
            f"{status.rstrip('?')}; {restart}",
            f"{status.rstrip('?')}; {restart}; {modify}",
        ):
            reader.reset_mock()
            reply = await ask(prompt)
            assert reply["needs_clarification"] and not reply.get("confirmation_token")
            assert audit.await_args.args[-1] == {"reason": "critical_intent"}
            reader.assert_not_awaited()

        with pytest.raises(HTTPException) as busy:
            await ask(f"{status.rstrip('?')}; {modify}")
        assert busy.value.status_code == 429
        reader.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "explain", "wan", "gateway", "navigate", "restart", "change"),
    [
        (
            "pl",
            "Wyjaśnij NAT",
            "Pokaż adres WAN",
            "A brama?",
            "Otwórz sekcję SSH",
            "Zrestartuj router",
            "Wyłącz konto Ania",
        ),
        (
            "en",
            "Explain NAT",
            "Show the WAN IP",
            "And the gateway?",
            "Where can I find SSH access?",
            "Reboot the router",
            "Disable account Ania",
        ),
    ],
)
async def test_compound_information_keeps_sources_navigation_and_live_reads(
    monkeypatch, language, explain, wan, gateway, navigate, restart, change
):
    from api.admin.voice import assistant_session, knowledge, panel_guide
    from api.admin.voice.dispatcher import ExecutionResult

    def snapshot(operation, language, **kwargs):
        return ExecutionResult(
            action=operation,
            success=True,
            message="LIVE " + operation,
            speech_text=operation,
            details={"source": "fixture-live"},
        )

    reader = AsyncMock(side_effect=snapshot)
    audit = AsyncMock()
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session, "read_status", reader)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", audit)
    monkeypatch.setattr(
        voice._engine,
        "interpret_routine",
        MagicMock(
            side_effect=AssertionError("A recognized compound read used the model")
        ),
    )
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})
    user = SimpleNamespace(username="admin")
    identifier = uuid4()

    async def ask(prompt):
        payload = voice.AssistantRequest(prompt=prompt, conversation_id=identifier)
        return await voice.plan_assistant_action(payload, request, user)

    article = knowledge.answer(explain, language)
    destination = panel_guide.answer(navigate, language)
    assert article and destination
    conjunction = "i" if language == "pl" else "and"
    async with voice._voice_job:
        answer = await ask(f"{explain} {conjunction} {wan}")
        assert answer["message"] == f"{article['message']}\n\nLIVE get_wan_address"
        assert answer["details"]["sources"] == article["details"]["sources"]
        assert answer["details"]["results"][0]["data"] == {"source": "fixture-live"}
        assert answer["success"] and not answer.get("confirmation_token")
        assert (await ask(gateway))["message"] == "LIVE get_wan_ipv4_gateway"

        reverse = await ask(f"{wan}; {navigate}")
        assert reverse["message"] == f"LIVE get_wan_address\n\n{destination['message']}"
        assert reverse["details"]["navigation"] == destination["details"]["navigation"]
        assert reverse["details"]["results"][0]["data"] == {"source": "fixture-live"}

        if language == "pl":
            identity = "Otwórz sekcję „Identyfikacja osoby lub urządzenia”"
            answer = await ask(f"{identity} {conjunction} {wan}")
            expected = panel_guide.answer(identity, language)
            assert expected is not None
            assert answer["details"]["navigation"] == expected["details"]["navigation"]
            assert answer["details"]["results"][0]["data"] == {"source": "fixture-live"}

        reader.reset_mock()
        separated = await ask(f"{explain}; {change}")
        assert separated["needs_clarification"] and not separated.get(
            "confirmation_token"
        )
        assert (await ask(gateway))["needs_clarification"]

        blocked = await ask(f"{explain}; {wan}; {restart}")
        assert blocked["needs_clarification"] and not blocked.get("confirmation_token")
        assert audit.await_args.args[-1] == {"reason": "critical_intent"}
        reader.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "notice"),
    [
        ("pl", "Pełne wyniki są w panelu."),
        ("en", "The full results are shown in the panel."),
    ],
)
@pytest.mark.parametrize("long_step", [None, "first", "second"])
async def test_compound_reads_preserve_native_speech_without_cutting_steps(
    monkeypatch, language, notice, long_step
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult
    from api.admin.voice.help_catalog import READ_EXAMPLES
    from api.admin.voice.tts import MAX_TTS_LENGTH

    wan, lan = "get_wan_address", "get_router_lan_ipv4"
    phrases = {wan: "192.0.2.18.", lan: "192.0.2.1."}
    long_phrase = "Status. " * MAX_TTS_LENGTH
    details = {op: f"Detailed {op} evidence. " * MAX_TTS_LENGTH for op in (wan, lan)}

    async def read(operation, language, **kwargs):
        large = (long_step == "first" and operation == wan) or (
            long_step == "second" and operation == lan
        )
        return ExecutionResult(
            action=operation,
            success=True,
            message=details[operation],
            speech_text=long_phrase if large else phrases[operation],
            details={"read": operation},
        )

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(assistant_session.actions, "read_status", read)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    synthesize = MagicMock()
    monkeypatch.setattr(voice.piper_tts, "synthesize_base64", synthesize)
    index = 0 if language == "pl" else 1
    prompt = "; ".join(READ_EXAMPLES[op][index].rstrip("?") for op in (wan, lan))
    payload = voice.AssistantRequest(prompt=prompt, conversation_id=uuid4())
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer test")]})

    async with voice._voice_job:
        reply = await voice.plan_assistant_action(
            payload, request, SimpleNamespace(username="admin")
        )

    expected = {
        None: f"{phrases[wan]} {phrases[lan]}",
        "first": notice,
        "second": f"{phrases[wan]} {notice}",
    }
    assert reply["success"] and reply["speech_pending"]
    assert reply["speech_language"] == language
    assert reply["speech_text"] == expected[long_step]
    assert len(reply["speech_text"]) <= MAX_TTS_LENGTH
    assert reply["message"] == "; ".join(details.values())
    assert reply["details"]["results"] == [
        {"success": True, "message": details[op], "data": {"read": op}}
        for op in (wan, lan)
    ]
    synthesize.assert_not_called()


@pytest.mark.parametrize(("language", "other"), [("pl", "en"), ("en", "pl")])
async def test_deferred_speech_keeps_the_language_used_to_build_the_reply(
    monkeypatch, language, other
):
    from api.admin.models.responses import AssistantActionResponse
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    configured = MagicMock(return_value=language)
    feedback = MagicMock(return_value=True)
    monkeypatch.setattr("api.i18n.get_configured_language", configured)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", feedback)
    synthesize = MagicMock()
    monkeypatch.setattr(voice.piper_tts, "synthesize_base64", synthesize)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    async def read(operation, selected_language, **kwargs):
        assert operation == "get_admin_wan_access_status"
        assert selected_language == language
        configured.return_value = other
        message = "Stan panelu" if language == "pl" else "Panel status"
        return ExecutionResult(
            action=operation, success=True, message=message, speech_text=message
        )

    monkeypatch.setattr(assistant_session, "read_status", read)
    request = Request({"type": "http", "headers": []})
    payload = voice.AssistantRequest(
        prompt="Czy panel administratora jest dostępny z internetu?",
        conversation_id=uuid4(),
        language=other,
    )
    user = SimpleNamespace(username="admin")
    reply = AssistantActionResponse.model_validate(
        await voice.plan_assistant_action(payload, request, user)
    )
    assert reply.speech_pending and reply.speech_language == language
    assert not reply.audio_base64
    assert configured.return_value == other

    configured.return_value = language
    feedback.return_value = False
    reply = AssistantActionResponse.model_validate(
        await voice.plan_assistant_action(payload, request, user)
    )
    assert reply.success and not reply.speech_pending and reply.speech_language is None
    synthesize.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("accept", ["audio/wav", "application/json"])
async def test_tts_preserves_wav_and_checks_fresh_proof_for_json(monkeypatch, accept):
    from base64 import b64encode

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: True)
    proof = AsyncMock(return_value=False)
    monkeypatch.setattr(voice, "has_fresh_proof", proof)
    wav = b"fixture-wave"
    synthesize = MagicMock(return_value=wav)
    monkeypatch.setattr(voice.piper_tts, "synthesize_wav", synthesize)
    request = Request({"type": "http", "headers": [(b"accept", accept.encode())]})
    payload = voice.VoiceTTSRequest(text="Status", language="en")
    admin = SimpleNamespace(username="admin")

    with pytest.raises(HTTPException) as rejection:
        await voice.generate_voice_tts(request, payload, admin)
    assert rejection.value.status_code == 403
    synthesize.assert_not_called()
    proof.return_value = True
    async with voice._voice_job:
        with pytest.raises(HTTPException) as busy:
            await voice.generate_voice_tts(request, payload, admin)
    assert busy.value.status_code == 429
    assert busy.value.detail["error_code"] == "VOICE_TTS_BUSY"
    synthesize.assert_not_called()
    response = await voice.generate_voice_tts(request, payload, admin)
    assert response.media_type == accept
    assert response.headers["cache-control"] == "no-store"
    if accept == "application/json":
        assert json.loads(response.body) == {
            "audio_base64": b64encode(wav).decode("ascii")
        }
    else:
        assert response.body == wav
    synthesize.assert_called_once_with("Status", None, language="en")


def test_dependency_lock_has_no_python_llama_binding_or_pickle_cache():
    root = Path(__file__).resolve().parents[2]
    pins = (root / "requirements.lock").read_text(encoding="utf-8")
    assert "llama-cpp-python==" not in pins
    assert "diskcache==" not in pins


@pytest.mark.parametrize("identity", ["anonymous", "member", "household-admin"])
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/status"),
        ("GET", "/history"),
        ("POST", "/execute"),
        ("POST", "/parse"),
        ("POST", "/tts"),
        ("POST", "/history/clear"),
        ("POST", "/assistant/plan"),
        ("POST", "/assistant/confirm"),
        ("POST", "/assistant/cancel"),
        ("POST", "/transcribe"),
        ("POST", "/stream-ticket"),
    ],
)
def test_voice_endpoints_deny_callers_outside_admin_panel(identity, method, path):
    app = FastAPI()
    app.include_router(voice.voice_router)

    @app.middleware("http")
    async def listener_scope(request: Request, call_next):
        request.state.household_listener = identity == "household-admin"
        return await call_next(request)

    async def current_user():
        if identity == "anonymous":
            raise HTTPException(401, "Authentication required")
        return User(
            username="test-user",
            role="admin" if identity == "household-admin" else "user",
            full_name="Test User",
            email="test@example.invalid",
            hashed_password="test-hash",
        )

    app.dependency_overrides[voice.get_current_user_from_request] = current_user
    token = "test-csrf-token-" + "a" * 16
    with (
        TestClient(app) as client,
        patch.object(voice._engine, "parse_command") as parse,
    ):
        client.cookies.set("__Host-csrf_token", token)
        response = client.request(
            method,
            "/voice" + path,
            json={"prompt": "Check network status", "text": "Status"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == (401 if identity == "anonymous" else 403)
        parse.assert_not_called()
