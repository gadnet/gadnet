#!/usr/bin/env python3
"""Pull a GADNET local-server certificate and reload a TLS service."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import plistlib
import re
import secrets
import shlex
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit


def dns_name(value):
    labels = value.split(".")
    if len(value) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        raise ValueError("Invalid DNS name")
    return value


OPENSSL = "openssl"


def openssl(*args, data=b""):
    return subprocess.run(
        [OPENSSL, *args], input=data, stdout=subprocess.PIPE, check=True, timeout=30
    ).stdout


def fetch(args):
    config = (
        "[req]\nprompt=no\ndistinguished_name=dn\nattributes=proof\n"
        f"[dn]\nCN={args.domain}\n[proof]\nchallengePassword={int(time.time())}\n"
    )
    with tempfile.TemporaryDirectory() as work:
        cfg = Path(work) / "csr.cnf"
        cfg.write_text(config, encoding="ascii")
        command = ["req", "-new", "-key", str(args.key), "-config", str(cfg)]
        csr = openssl(*command)
    url = urlsplit(args.router)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or url.path not in ("", "/")
        or url.query
        or url.fragment
    ):
        raise ValueError("--router must be an HTTPS origin")
    tls = ssl.create_default_context(cafile=str(args.router_ca))
    with contextlib.closing(
        http.client.HTTPSConnection(url.hostname, url.port, context=tls, timeout=90)
    ) as connection:
        connection.request(
            "POST",
            "/pki/local-certificates/" + args.domain + "/sync",
            body=json.dumps({"csr": csr.decode("ascii")}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"Router returned HTTP {response.status}")
        body = response.read(131073)
        if len(body) > 131072:
            raise ValueError("Oversized router response")
        return json.loads(body)


def enrolled_names(result, domain):
    names = ["DNS:" + dns_name(n) for n in result["dns_names"]]
    names += ["IP:" + str(ipaddress.ip_address(n)) for n in result["ip_addresses"]]
    if "DNS:" + domain not in names:
        raise ValueError("Unexpected enrollment identity")
    return names


def check_leaf_owner(leaf, domain, public_key):
    subject = openssl(
        "x509",
        "-noout",
        "-subject",
        "-nameopt",
        "sep_multiline,oid,esc_ctrl,esc_msb",
        data=leaf,
    )
    if re.findall(rb"^ +2\.5\.4\.3=(.*)$", subject, re.MULTILINE) != [
        domain.encode("ascii")
    ]:
        raise ValueError("Certificate belongs to a different domain")
    if openssl("x509", "-noout", "-pubkey", data=leaf) != public_key:
        raise ValueError("Certificate belongs to a different private key")


def validated_chain(args, directory, public_key):
    result = fetch(args)
    names = enrolled_names(result, args.domain)
    chain = result["certificate"].encode("ascii")
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----", chain
    )
    if len(blocks) < 2 or b"".join(chain.split()) != b"".join(b"".join(blocks).split()):
        raise ValueError("Expected a PEM leaf and intermediate chain")
    intermediate = directory / "intermediate.pem"
    intermediate.write_bytes(b"\n".join(blocks[1:]) + b"\n")
    openssl(
        "verify",
        "-no-CApath",
        "-no-CAstore",
        "-CAfile",
        str(args.issuer_ca),
        "-untrusted",
        str(intermediate),
        "-purpose",
        "sslserver",
        "-verify_hostname",
        args.domain,
        data=blocks[0],
    )
    check_leaf_owner(blocks[0], args.domain, public_key)
    extension = openssl(
        "x509", "-noout", "-ext", "subjectAltName", data=blocks[0]
    ).decode("ascii")
    entries = [item.strip() for item in " ".join(extension.splitlines()[1:]).split(",")]
    actual = {
        (
            "IP:" + str(ipaddress.ip_address(entry[11:]))
            if entry.startswith("IP Address:")
            else entry
        )
        for entry in entries
    }
    if actual != set(names):
        raise ValueError(
            "Certificate DNS names or IP addresses differ from the router enrollment"
        )
    return chain


@contextlib.contextmanager
def install_lock(path):
    with path.open("a+b") as lock:
        if os.name == "nt":
            import msvcrt

            if lock.tell() == 0:
                lock.write(b"0")
                lock.flush()
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def replace_certificate(target, data):
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            if target.exists():
                metadata = target.stat()
                if os.name == "posix":
                    os.fchown(out.fileno(), metadata.st_uid, metadata.st_gid)
                os.chmod(temp, stat.S_IMODE(metadata.st_mode))
            else:
                os.chmod(temp, 0o644)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            os.replace(temp, target)
        finally:
            temp.unlink(missing_ok=True)


def reload_service(args):
    if args.iis:
        with tempfile.TemporaryDirectory() as work:
            bundle = str(Path(work) / "certificate.pfx")
            env = dict(
                os.environ,
                GADNET_PFX_PASSWORD=secrets.token_urlsafe(32),
                GADNET_IIS_HOST=args.domain,
                GADNET_PFX_PATH=bundle,
            )
            subprocess.run(
                [
                    OPENSSL,
                    "pkcs12",
                    "-export",
                    "-inkey",
                    str(args.key),
                    "-in",
                    str(args.fullchain),
                    "-out",
                    bundle,
                    "-passout",
                    "env:GADNET_PFX_PASSWORD",
                ],
                env=env,
                check=True,
                timeout=30,
            )
            code = r"""
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration
$bindings = @(Get-WebBinding -Protocol https | Where-Object {
    ($_.bindingInformation -split ':')[-1] -eq $env:GADNET_IIS_HOST
})
if ($bindings.Count -ne 1 -or ([int]$bindings[0].sslFlags -band 3) -ne 1) {
    throw 'Expected one HTTPS SNI binding using the local certificate store'
}
$password = ConvertTo-SecureString $env:GADNET_PFX_PASSWORD -AsPlainText -Force
$cert = Import-PfxCertificate -FilePath $env:GADNET_PFX_PATH -CertStoreLocation Cert:\LocalMachine\My -Password $password |
    Where-Object { $_.HasPrivateKey } | Select-Object -First 1
if (-not $cert) { throw 'No certificate with private key imported' }
$bindings[0].AddSslCertificate($cert.Thumbprint, 'My')
"""
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", code],
                env=env,
                check=True,
                timeout=90,
            )
    elif args.reload:
        subprocess.run(args.reload, check=True, timeout=90)


def install_schedule(args):
    directory = args.fullchain.absolute().parent
    identifier = (
        "gadnet-certbot-"
        + hashlib.sha256(str(args.fullchain.absolute()).encode()).hexdigest()[:16]
    )
    executable = str(Path(sys.executable).resolve())
    command = [
        executable,
        str(Path(__file__).resolve()),
        "--domain",
        args.domain,
        "--router",
        args.router,
        "--key",
        str(args.key.absolute()),
        "--fullchain",
        str(args.fullchain.absolute()),
        "--router-ca",
        str(args.router_ca.absolute()),
        "--issuer-ca",
        str(args.issuer_ca.absolute()),
    ]
    command.extend(["--openssl", OPENSSL])
    if args.iis:
        command.append("--iis")
    elif args.reload:
        binary = shutil.which(args.reload[0])
        if not binary:
            raise ValueError("Reload executable is missing")
        command += ["--reload", os.path.abspath(binary), *args.reload[1:]]
    envpath = os.pathsep.join([str(Path(OPENSSL).parent), os.defpath])
    if os.name == "nt":
        env = dict(
            os.environ,
            GADNET_TASK=identifier,
            GADNET_PYTHON=executable,
            GADNET_ARGS=subprocess.list2cmdline(command[1:]),
            GADNET_CWD=str(directory),
        )
        script = """
$ErrorActionPreference = 'Stop'
$a = New-ScheduledTaskAction -Execute $env:GADNET_PYTHON -Argument $env:GADNET_ARGS -WorkingDirectory $env:GADNET_CWD
$t = New-ScheduledTaskTrigger -Daily -At 3:17am
$p = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType S4U -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -StartWhenAvailable
Register-ScheduledTask -TaskName $env:GADNET_TASK -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
"""
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            env=env,
            check=True,
        )
    elif sys.platform == "darwin":
        system = os.geteuid() == 0
        folder = (
            Path("/Library/LaunchDaemons")
            if system
            else Path.home() / "Library/LaunchAgents"
        )
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / (identifier + ".plist")
        payload = plistlib.dumps(
            {
                "Label": identifier,
                "ProgramArguments": command,
                "WorkingDirectory": str(directory),
                "StartCalendarInterval": {"Hour": 3, "Minute": 17},
                "EnvironmentVariables": {"PATH": envpath},
            }
        )
        replace_certificate(path, payload)
        scope = "system" if system else f"gui/{os.getuid()}"
        subprocess.run(
            ["launchctl", "bootout", scope + "/" + identifier], capture_output=True
        )
        subprocess.run(["launchctl", "bootstrap", scope, str(path)], check=True)
    else:
        existing = subprocess.run(
            ["crontab", "-l"],
            capture_output=True,
            text=True,
            env=dict(os.environ, LC_ALL="C"),
        )
        if existing.returncode and not (
            existing.returncode == 1
            and (
                "no crontab" in existing.stderr.lower()
                or "no such file" in existing.stderr.lower()
            )
        ):
            raise ValueError(
                "Cannot read the existing crontab: " + existing.stderr.strip()
            )
        marker = " # " + identifier
        line = (
            "cd "
            + shlex.quote(str(directory))
            + " && PATH="
            + shlex.quote(envpath)
            + " "
            + shlex.join(command)
        )
        if any(c in line for c in ("\n", "\r", "%")):
            raise ValueError("Cron paths cannot contain a newline or percent sign")
        lines = [
            entry
            for entry in existing.stdout.splitlines()
            if not entry.endswith(marker)
        ]
        lines.append("17 3 * * * " + line + marker)
        subprocess.run(
            ["crontab", "-"], input="\n".join(lines) + "\n", text=True, check=True
        )
    print("Daily certificate sync scheduled:", identifier)


def sync(args):
    target = args.fullchain.absolute()
    if target.is_symlink() or target.resolve() == args.key.resolve():
        raise ValueError("--fullchain must be a dedicated regular certificate path")
    pending = target.with_name(target.name + ".reload-pending")
    with install_lock(
        target.with_name(target.name + ".lock")
    ), tempfile.TemporaryDirectory() as work:
        previous = target.read_bytes() if target.exists() else None
        public_key = openssl("pkey", "-in", str(args.key), "-pubout")
        binding = target.with_name(target.name + ".enrollment.json")
        identity = {
            "domain": args.domain,
            "router": args.router.rstrip("/"),
            "router_ca": hashlib.sha256(args.router_ca.read_bytes()).hexdigest(),
            "issuer_ca": hashlib.sha256(args.issuer_ca.read_bytes()).hexdigest(),
            "public_key": hashlib.sha256(public_key).hexdigest(),
        }
        if binding.is_symlink() or (
            binding.exists() and json.loads(binding.read_bytes()) != identity
        ):
            raise ValueError(
                "This certificate path is enrolled with a different router, CA, domain or key"
            )
        if previous is not None:
            check_leaf_owner(previous, args.domain, public_key)
        chain = validated_chain(args, Path(work), public_key)
        if not binding.exists():
            replace_certificate(
                binding, json.dumps(identity, sort_keys=True).encode("ascii")
            )
        changed = previous != chain
        if not changed and not pending.exists() and not args.install_schedule:
            print("Certificate is current")
            return
        pending.touch(mode=0o600)
        if changed:
            replace_certificate(target, chain)
        try:
            reload_service(args)
        except (OSError, subprocess.SubprocessError):
            if changed and previous is not None:
                replace_certificate(target, previous)
                reload_service(args)
            elif changed:
                target.unlink()
            raise
        pending.unlink()
        print("Certificate installed", hashlib.sha256(chain).hexdigest())


def main():
    global OPENSSL
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="Path to OpenSSL")
    parser.add_argument(
        "--install-schedule",
        action="store_true",
        help="Install a daily job after the first successful sync",
    )
    parser.add_argument(
        "--iis",
        action="store_true",
        help="Update the matching Windows IIS HTTPS SNI binding",
    )
    parser.add_argument(
        "--router", required=True, help="HTTPS router origin, including port"
    )
    parser.add_argument(
        "--router-ca", type=Path, required=True, help="Trusted CA for router HTTPS"
    )
    parser.add_argument(
        "--issuer-ca",
        type=Path,
        required=True,
        help="Trusted root of the local server certificate",
    )
    parser.add_argument("--domain", required=True, type=dns_name)
    parser.add_argument(
        "--key", required=True, type=Path, help="Existing enrolled PEM private key"
    )
    parser.add_argument(
        "--fullchain", required=True, type=Path, help="Service's PEM chain file"
    )
    parser.add_argument(
        "--reload",
        nargs=argparse.REMAINDER,
        help="Service reload command and arguments",
    )
    try:
        args = parser.parse_args()
        binary = shutil.which(args.openssl)
        if not binary:
            parser.error("OpenSSL executable not found")
        OPENSSL = str(Path(binary).absolute())
        if args.iis and (os.name != "nt" or args.reload):
            parser.error("--iis requires Windows and handles its own service binding")
        sync(args)
        if args.install_schedule:
            install_schedule(args)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        http.client.HTTPException,
    ) as exc:
        sys.exit(f"Certificate sync failed: {exc}")


if __name__ == "__main__":
    main()
