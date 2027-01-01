"""Encrypt signed snapshots or unpack them into a new, verified directory.

Operator-side Linux/WSL tool. Requires GnuPG and the existing manifest verifier
(OpenSSL 3.5 for SLH-DSA). Never applies a restore to a running router.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
from typing import BinaryIO

DEFAULT_MAX_BYTES = 16 * 1024**3


class ExportError(RuntimeError):
    pass


class _RegularTarInfo(tarfile.TarInfo):
    def _proc_member(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
            raise ExportError("Unsupported archive member type")
        return super()._proc_member(archive)  # type: ignore[misc]


def _require_private_directory(path: Path) -> None:
    if path.stat().st_mode & 0o077:
        raise ExportError(
            "Staging filesystem must enforce private directory permissions"
        )


def _verify(directory: Path, public_key: Path) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from scripts.lib.backup_manifest import verify_snapshot

    verify_snapshot(directory, public_key)


def _validate_passphrase(passphrase: str) -> bytes:
    encoded = passphrase.encode("utf-8")
    if (
        len(passphrase) < 12
        or len(encoded) > 1024
        or any(c in passphrase for c in "\r\n\x00")
    ):
        raise ExportError(
            "Passphrase must have at least 12 characters, at most 1024 UTF-8 bytes, and no line breaks or NUL"
        )
    return encoded


@contextlib.contextmanager
def _secret_fd(passphrase: str) -> Iterator[int]:
    encoded = _validate_passphrase(passphrase)
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, encoded + b"\n")
        os.close(write_fd)
        write_fd = -1
        yield read_fd
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def _gpg(home: Path, fd: int) -> list[str]:
    return [
        "gpg",
        "--no-options",
        "--homedir",
        str(home),
        "--batch",
        "--quiet",
        "--no-autostart",
        "--no-symkey-cache",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        str(fd),
        "--status-fd",
        "2",
    ]


def _encrypt_directory(
    directory: Path, output: BinaryIO, passphrase: str, home: Path
) -> None:
    with _secret_fd(passphrase) as fd:
        command = _gpg(home, fd) + [
            "--cipher-algo",
            "AES256",
            "--force-mdc",
            "--s2k-mode",
            "3",
            "--s2k-digest-algo",
            "SHA256",
            "--s2k-count",
            "65011712",
            "--compress-algo",
            "none",
            "--output",
            "-",
            "--symmetric",
        ]
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=subprocess.PIPE,
            pass_fds=(fd,),
        )
        try:
            assert process.stdin is not None
            with tarfile.open(
                fileobj=process.stdin, mode="w|gz", format=tarfile.USTAR_FORMAT
            ) as archive:
                for entry in sorted(directory.iterdir()):
                    archive.add(entry, arcname=entry.name)
            process.stdin.close()
            process.stdin = None
            _, errors = process.communicate(timeout=600)
            if process.returncode != 0:
                raise ExportError("GnuPG encryption failed")
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
            for stream in (process.stdin, process.stderr):
                if stream is not None:
                    stream.close()


def export_snapshot(
    source: Path, output: Path, public_key: Path, passphrase: str
) -> None:
    _validate_passphrase(passphrase)
    source = source.resolve(strict=True)
    if output.resolve().is_relative_to(source):
        raise ExportError("Export output must be outside the source snapshot")
    if os.path.lexists(output):
        raise ExportError("Export output already exists")
    _verify(source, public_key)
    with tempfile.TemporaryDirectory(prefix="gadnet-export-") as temporary:
        stage = Path(temporary)
        _require_private_directory(stage)
        snapshot = stage / "snapshot"
        shutil.copytree(source, snapshot, symlinks=True)
        _verify(snapshot, public_key)
        home = stage / "gpg"
        home.mkdir(mode=0o700)
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as encrypted:
                _encrypt_directory(snapshot, encrypted, passphrase, home)
                encrypted.flush()
                os.fsync(encrypted.fileno())
        except BaseException:
            output.unlink(missing_ok=True)
            raise


def _decrypt(
    archive: Path, output: BinaryIO, passphrase: str, home: Path, max_bytes: int
) -> None:
    with _secret_fd(passphrase) as fd, archive.open(
        "rb"
    ) as encrypted, tempfile.TemporaryFile() as status:
        process = subprocess.Popen(
            _gpg(home, fd) + ["--output", "-", "--decrypt"],
            stdin=encrypted,
            stdout=subprocess.PIPE,
            stderr=status,
            pass_fds=(fd,),
        )
        try:
            assert process.stdout is not None
            used = 0
            while chunk := process.stdout.read(1024 * 1024):
                used += len(chunk)
                if used > max_bytes:
                    raise ExportError("Decrypted archive exceeds the byte budget")
                output.write(chunk)
            process.wait(timeout=600)
            status.seek(0)
            lines = status.read(65536).splitlines()
            if (
                process.returncode != 0
                or b"[GNUPG:] GOODMDC" not in lines
                or b"[GNUPG:] DECRYPTION_OKAY" not in lines
            ):
                raise ExportError(
                    "Decryption or encrypted-message integrity verification failed"
                )
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
            if process.stdout is not None:
                process.stdout.close()


def _extract(archive: BinaryIO, destination: Path, max_bytes: int) -> None:
    used = 0
    seen: set[str] = set()
    with tarfile.open(fileobj=archive, mode="r:gz", tarinfo=_RegularTarInfo) as bundle:
        for member in bundle:
            path = PurePosixPath(member.name)
            name = path.as_posix()
            if (
                path.is_absolute()
                or not path.parts
                or ".." in path.parts
                or "\\" in member.name
                or name in seen
                or len(seen) >= 100000
                or member.issparse()
                or not (member.isfile() or member.isdir())
            ):
                raise ExportError("Unsafe archive member")
            seen.add(name)
            target = destination.joinpath(*path.parts)
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            used += member.size
            if member.size < 0 or used > max_bytes:
                raise ExportError("Unpacked archive exceeds the byte budget")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            contents = bundle.extractfile(member)
            if contents is None:
                raise ExportError("Archive file has no contents")
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with contents, os.fdopen(descriptor, "wb") as output:
                shutil.copyfileobj(contents, output, length=1024 * 1024)


def unpack_snapshot(
    archive: Path,
    destination: Path,
    public_key: Path,
    passphrase: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> None:
    _validate_passphrase(passphrase)
    if max_bytes <= 0:
        raise ExportError("Byte budget must be positive")
    if os.path.lexists(destination):
        raise ExportError("Unpack destination already exists")
    if not archive.is_file():
        raise ExportError("Encrypted archive must be a regular file")
    with tempfile.TemporaryDirectory(
        prefix=".gadnet-unpack-", dir=destination.parent
    ) as temporary:
        stage = Path(temporary)
        _require_private_directory(stage)
        home, snapshot = stage / "gpg", stage / "snapshot"
        home.mkdir(mode=0o700)
        snapshot.mkdir(mode=0o700)
        with tempfile.TemporaryFile(dir=stage) as cleartext:
            _decrypt(archive, cleartext, passphrase, home, max_bytes + 64 * 1024**2)
            cleartext.seek(0)
            _extract(cleartext, snapshot, max_bytes)
        _verify(snapshot, public_key)
        destination.mkdir(mode=0o700)
        try:
            os.replace(snapshot, destination)
        except BaseException:
            destination.rmdir()
            raise


def verify_export(
    archive: Path,
    public_key: Path,
    passphrase: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> None:
    with tempfile.TemporaryDirectory(prefix=".gadnet-verify-") as temporary:
        stage = Path(temporary)
        _require_private_directory(stage)
        unpack_snapshot(
            archive, stage / "snapshot", public_key, passphrase, max_bytes=max_bytes
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("export", "unpack", "verify"))
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?")
    parser.add_argument("--pubkey", type=Path, required=True)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    args = parser.parse_args()
    if args.command == "verify" and args.destination is not None:
        parser.error("verify does not accept a destination")
    if args.command != "verify" and args.destination is None:
        parser.error("export and unpack require a destination")
    if not sys.stdin.isatty():
        parser.error("An interactive terminal is required for passphrase entry")
    passphrase = getpass.getpass("Backup passphrase: ")
    if (
        args.command == "export"
        and getpass.getpass("Repeat passphrase: ") != passphrase
    ):
        parser.error("Passphrases do not match")
    try:
        if args.command == "verify":
            verify_export(
                args.source, args.pubkey, passphrase, max_bytes=args.max_bytes
            )
        elif args.command == "export":
            assert args.destination is not None
            export_snapshot(args.source, args.destination, args.pubkey, passphrase)
        else:
            assert args.destination is not None
            unpack_snapshot(
                args.source,
                args.destination,
                args.pubkey,
                passphrase,
                max_bytes=args.max_bytes,
            )
    except Exception as error:
        print(f"Backup operation failed: {error}", file=sys.stderr)
        return 1
    result = args.source if args.command == "verify" else args.destination
    print(f"Verified backup {args.command} completed: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
