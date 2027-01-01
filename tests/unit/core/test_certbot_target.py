import ipaddress
import json
import os
import plistlib
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from api.static.tools import gadnet_certbot as bot


def test_site_binding_and_ip_changes(tmp_path, monkeypatch):
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    ip = "192.168.1.9"
    domain = "netflix.lan"

    def cert(name, addr, ca=False):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .public_key((issuer_key if ca else key).public_key())
            .serial_number(x509.random_serial_number())
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=None), critical=True
            )
        )
        if not ca:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName(name), x509.IPAddress(ipaddress.ip_address(addr))]
                ),
                critical=False,
            )
        return builder.sign(issuer_key, hashes.SHA256()).public_bytes(
            serialization.Encoding.PEM
        )

    root = cert("Test CA", None, True)
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(root)
    private = tmp_path / "privkey.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    dest = tmp_path / "fullchain.pem"
    args = SimpleNamespace(
        domain=domain,
        router="https://router.lan",
        key=private,
        router_ca=anchor,
        issuer_ca=anchor,
        fullchain=dest,
        install_schedule=False,
    )
    reload = Mock()
    monkeypatch.setattr(bot, "reload_service", reload)
    leaf = cert(domain, ip)
    response = {
        "certificate": (leaf + root).decode(),
        "dns_names": [domain],
        "ip_addresses": [ip],
    }
    fetch = Mock(return_value=response)
    monkeypatch.setattr(bot, "fetch", fetch)

    foreign = cert("nas.lan", ip) + root
    dest.write_bytes(foreign)
    with pytest.raises(ValueError, match="different domain"):
        bot.sync(args)
    assert dest.read_bytes() == foreign
    fetch.assert_not_called()
    reload.assert_not_called()

    dest.unlink()
    bot.sync(args)
    assert dest.read_bytes() == leaf + root
    reload.assert_called_once()
    reload.reset_mock()
    bot.sync(args)
    reload.assert_not_called()
    new_ip = "192.168.1.10"
    response["ip_addresses"] = [new_ip]
    with pytest.raises(ValueError, match="IP addresses"):
        bot.sync(args)
    assert dest.read_bytes() == leaf + root
    reload.assert_not_called()

    renewed = cert(domain, new_ip) + root
    response["certificate"] = renewed.decode()
    reload.side_effect = [OSError("reload failed"), None]
    with pytest.raises(OSError, match="reload failed"):
        bot.sync(args)
    assert dest.read_bytes() == leaf + root
    reload.reset_mock(side_effect=True)
    bot.sync(args)
    assert dest.read_bytes() == renewed
    reload.assert_called_once()
    dest.unlink()
    args.router = "https://other-router.lan"
    fetch.reset_mock()
    with pytest.raises(ValueError, match="different router"):
        bot.sync(args)
    fetch.assert_not_called()
    assert not dest.exists()


@pytest.fixture
def client_args(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    private = tmp_path / "key.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return SimpleNamespace(
        domain="nas.lan",
        router="https://router.lan:444",
        key=private,
        router_ca=tmp_path / "router.pem",
        issuer_ca=tmp_path / "issuer.pem",
        fullchain=tmp_path / "fullchain.pem",
        reload=None,
        iis=False,
        install_schedule=False,
    )


def test_fetch_proves_possession_without_requesting_new_names(client_args, monkeypatch):
    connection = Mock()
    transport = Mock(return_value=connection)
    tls = Mock()
    monkeypatch.setattr(bot.http.client, "HTTPSConnection", transport)
    monkeypatch.setattr(bot.ssl, "create_default_context", tls)
    response = connection.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"certificate":"current"}'
    assert bot.fetch(client_args) == {"certificate": "current"}
    tls.assert_called_once_with(cafile=str(client_args.router_ca))
    transport.assert_called_once_with(
        "router.lan", 444, context=tls.return_value, timeout=90
    )
    call = connection.request.call_args
    assert call.args == ("POST", "/pki/local-certificates/nas.lan/sync")
    payload = json.loads(call.kwargs["body"])
    assert set(payload) == {"csr"}
    csr = x509.load_pem_x509_csr(payload["csr"].encode())
    assert csr.is_signature_valid and len(csr.extensions) == 0
    assert csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "nas.lan"
    key = serialization.load_pem_private_key(
        client_args.key.read_bytes(), password=None
    )
    assert csr.public_key().public_numbers() == key.public_key().public_numbers()
    response.status = 403
    with pytest.raises(ValueError, match="HTTP 403"):
        bot.fetch(client_args)
    response.status = 200
    response.read.return_value = b"x" * 131073
    with pytest.raises(ValueError, match="Oversized"):
        bot.fetch(client_args)
    client_args.router = "http://router.lan"
    with pytest.raises(ValueError, match="HTTPS origin"):
        bot.fetch(client_args)


def test_cli_runs_schedule_only_after_success(client_args, monkeypatch):
    argv = [
        "gadnet-certbot",
        "--install-schedule",
        "--domain",
        client_args.domain,
        "--router",
        client_args.router,
        "--key",
        str(client_args.key),
        "--router-ca",
        str(client_args.router_ca),
        "--issuer-ca",
        str(client_args.issuer_ca),
        "--fullchain",
        str(client_args.fullchain),
    ]
    monkeypatch.setattr(bot.sys, "argv", argv)
    monkeypatch.setattr(bot, "OPENSSL", bot.OPENSSL)
    calls = Mock()
    monkeypatch.setattr(bot, "sync", calls.sync)
    monkeypatch.setattr(bot, "install_schedule", calls.schedule)
    bot.main()
    args = calls.sync.call_args.args[0]
    assert args.domain == client_args.domain and args.key == client_args.key
    calls.schedule.assert_called_once_with(args)
    calls.reset_mock()
    calls.sync.side_effect = ValueError("unavailable enrollment")
    with pytest.raises(SystemExit, match="unavailable enrollment"):
        bot.main()
    calls.schedule.assert_not_called()


@pytest.mark.skipif(os.name != "posix", reason="POSIX crontab")
def test_cron_preserves_other_jobs_and_replaces_own_entry(client_args, monkeypatch):
    client_args.reload = ["openssl", "version"]
    current = subprocess.CompletedProcess([], 1, "", "no crontab for user")
    run = Mock(return_value=current)
    monkeypatch.setattr(bot.sys, "platform", "linux")
    monkeypatch.setattr(bot.subprocess, "run", run)
    bot.install_schedule(client_args)
    command = run.call_args.kwargs["input"]
    assert client_args.domain in command and "--reload" in command
    assert run.call_args.args[0] == ["crontab", "-"]
    current.returncode, current.stdout = 0, "0 1 * * * other-job\n" + command
    bot.install_schedule(client_args)
    assert run.call_args.kwargs["input"] == current.stdout
    current.returncode, current.stderr = 2, "permission denied"
    with pytest.raises(ValueError, match="Cannot read"):
        bot.install_schedule(client_args)


@pytest.mark.skipif(os.name != "posix", reason="POSIX launch agent")
def test_launch_agent_keeps_arguments_and_daily_schedule(
    client_args, tmp_path, monkeypatch
):
    monkeypatch.setattr(bot.sys, "platform", "darwin")
    monkeypatch.setattr(bot.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    run = Mock()
    monkeypatch.setattr(bot.subprocess, "run", run)
    bot.install_schedule(client_args)
    plist = next((tmp_path / "Library" / "LaunchAgents").glob("*.plist"))
    job = plistlib.loads(plist.read_bytes())
    assert job["StartCalendarInterval"] == {"Hour": 3, "Minute": 17}
    assert job["ProgramArguments"][-2:] == ["--openssl", bot.OPENSSL]
    assert job["WorkingDirectory"] == str(tmp_path)
    assert run.call_args.args[0] == [
        "launchctl",
        "bootstrap",
        f"gui/{bot.os.getuid()}",
        str(plist),
    ]


def test_reload_passes_service_arguments_separately(client_args, monkeypatch):
    client_args.reload = ["test-service", "reload", "name with spaces"]
    run = Mock()
    monkeypatch.setattr(bot.subprocess, "run", run)
    bot.reload_service(client_args)
    run.assert_called_once_with(client_args.reload, check=True, timeout=90)
