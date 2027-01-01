import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
from scripts.lib import backup_manifest as manifest
from scripts.tools import backup_export as tool

PASSPHRASE = "synthetic-backup-test-passphrase"
pytestmark = pytest.mark.skipif(shutil.which("gpg") is None, reason="GnuPG required")


@pytest.fixture(scope="module")
def signing_keys(tmp_path_factory):
    root = tmp_path_factory.mktemp("export-signing")
    private, public = root / "private.pem", root / "public.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(private)],
        check=True,
        capture_output=True,
        timeout=30,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
        check=True,
        capture_output=True,
        timeout=10,
    )
    return private, public


@pytest.fixture
def snapshot(tmp_path, signing_keys):
    source = tmp_path / "snapshot"
    (source / "data").mkdir(parents=True)
    (source / "data" / "synthetic.rdb").write_bytes(
        b"synthetic database contents\x00" * 64
    )
    manifest.build_manifest(source, "test")
    manifest.sign_manifest(source, signing_keys[0])
    return source


@pytest.fixture(scope="module")
def other_public_key(tmp_path_factory):
    root = tmp_path_factory.mktemp("other-signing")
    private, public = root / "private.pem", root / "public.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(private)],
        check=True,
        capture_output=True,
        timeout=30,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
        check=True,
        capture_output=True,
        timeout=10,
    )
    return public


@pytest.mark.parametrize("failure", [None, "password", "signature", "budget"])
def test_verify_export_cleans_plaintext(
    snapshot, signing_keys, other_public_key, tmp_path, monkeypatch, failure
):
    encrypted = tmp_path / "backup.gpg"
    tool.export_snapshot(snapshot, encrypted, signing_keys[1], PASSPHRASE)
    original = encrypted.read_bytes()
    staging = tmp_path / "temporary"
    staging.mkdir(mode=0o700)
    monkeypatch.setattr(tool.tempfile, "tempdir", str(staging))
    password = "incorrect-synthetic-passphrase" if failure == "password" else PASSPHRASE
    public = other_public_key if failure == "signature" else signing_keys[1]
    if failure is None:
        monkeypatch.setattr(
            tool.sys,
            "argv",
            ["backup_export", "verify", str(encrypted), "--pubkey", str(public)],
        )
        monkeypatch.setattr(tool.sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr(tool.getpass, "getpass", lambda prompt: password)
        assert tool.main() == 0
    else:
        with pytest.raises((tool.ExportError, manifest.ManifestError)):
            tool.verify_export(
                encrypted,
                public,
                password,
                max_bytes=1 if failure == "budget" else tool.DEFAULT_MAX_BYTES,
            )
    assert list(staging.iterdir()) == []
    assert encrypted.read_bytes() == original


@pytest.mark.parametrize(
    "arguments",
    [["verify", "input", "unexpected"], ["export", "input"], ["unpack", "input"]],
)
def test_cli_rejects_invalid_destination_before_passphrase(monkeypatch, arguments):
    monkeypatch.setattr(
        tool.sys, "argv", ["backup_export", *arguments, "--pubkey", "key"]
    )
    with pytest.raises(SystemExit) as error:
        tool.main()
    assert error.value.code == 2


def test_real_export_and_verified_unpack(snapshot, signing_keys, tmp_path):
    encrypted, restored = tmp_path / "backup.gpg", tmp_path / "restored"
    tool.export_snapshot(snapshot, encrypted, signing_keys[1], PASSPHRASE)
    assert b"synthetic database contents" not in encrypted.read_bytes()
    assert b"synthetic.rdb" not in encrypted.read_bytes()
    assert os.stat(encrypted).st_mode & 0o777 == 0o600
    tool.unpack_snapshot(encrypted, restored, signing_keys[1], PASSPHRASE)
    assert (restored / "data/synthetic.rdb").read_bytes() == (
        snapshot / "data/synthetic.rdb"
    ).read_bytes()
    assert manifest.verify_snapshot(restored, signing_keys[1])["_signature"] == "valid"
    assert os.stat(restored).st_mode & 0o777 == 0o700
    assert os.stat(restored / "data/synthetic.rdb").st_mode & 0o777 == 0o600


@pytest.mark.parametrize("failure", ["password", "ciphertext", "signature", "budget"])
def test_failed_unpack_never_publishes_destination(
    snapshot, signing_keys, other_public_key, tmp_path, failure
):
    encrypted, destination = tmp_path / "backup.gpg", tmp_path / "unpacked"
    tool.export_snapshot(snapshot, encrypted, signing_keys[1], PASSPHRASE)
    password = PASSPHRASE
    public = signing_keys[1]
    if failure == "password":
        password = "a-different-synthetic-passphrase"
    elif failure == "ciphertext":
        data = bytearray(encrypted.read_bytes())
        data[len(data) // 2] ^= 1
        encrypted.write_bytes(data)
    elif failure == "signature":
        public = other_public_key
    with pytest.raises((tool.ExportError, manifest.ManifestError)):
        tool.unpack_snapshot(
            encrypted,
            destination,
            public,
            password,
            max_bytes=1 if failure == "budget" else tool.DEFAULT_MAX_BYTES,
        )
    assert not destination.exists()
    assert not list(tmp_path.glob(".gadnet-unpack-*"))


@pytest.mark.parametrize("tamper", ["payload", "extra_file", "manifest"])
def test_encryption_does_not_replace_manifest_authentication(
    snapshot, signing_keys, tmp_path, tamper
):
    if tamper == "payload":
        (snapshot / "data/synthetic.rdb").write_bytes(b"tampered contents")
    elif tamper == "extra_file":
        (snapshot / "extra").write_text("not signed")
    else:
        with (snapshot / "MANIFEST.json").open("a") as output:
            output.write(" ")
    home = tmp_path / "gpg"
    home.mkdir(mode=0o700)
    encrypted = tmp_path / "tampered.gpg"
    with encrypted.open("wb") as output:
        tool._encrypt_directory(snapshot, output, PASSPHRASE, home)
    destination = tmp_path / "unpacked"
    with pytest.raises(manifest.ManifestError):
        tool.unpack_snapshot(encrypted, destination, signing_keys[1], PASSPHRASE)
    assert not destination.exists()


def test_existing_unpack_directory_is_untouched(signing_keys, tmp_path):
    destination = tmp_path / "existing"
    destination.mkdir()
    marker = destination / "keep"
    marker.write_bytes(b"existing data")
    with pytest.raises(tool.ExportError):
        tool.unpack_snapshot(
            tmp_path / "absent.gpg", destination, signing_keys[1], PASSPHRASE
        )
    assert marker.read_bytes() == b"existing data"


def test_decrypted_archive_stream_has_a_byte_budget(snapshot, signing_keys, tmp_path):
    encrypted = tmp_path / "backup.gpg"
    tool.export_snapshot(snapshot, encrypted, signing_keys[1], PASSPHRASE)
    home = tmp_path / "gpg"
    home.mkdir(mode=0o700)
    with (tmp_path / "clear.tar.gz").open("w+b") as output:
        with pytest.raises(tool.ExportError, match="byte budget"):
            tool._decrypt(encrypted, output, PASSPHRASE, home, 1)
        assert output.tell() == 0


def test_non_private_staging_directory_is_refused(tmp_path):
    path = tmp_path / "public"
    path.mkdir(mode=0o755)
    with pytest.raises(tool.ExportError, match="private directory"):
        tool._require_private_directory(path)


def test_duplicate_archive_paths_are_refused(tmp_path):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        archive.addfile(tarfile.TarInfo("file"))
        archive.addfile(tarfile.TarInfo("./file"))
    data.seek(0)
    target = tmp_path / "unpack"
    target.mkdir()
    with pytest.raises(tool.ExportError, match="Unsafe archive"):
        tool._extract(data, target, 1024)


@pytest.mark.parametrize(
    "kind",
    [
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_SPARSE,
    ],
)
def test_extended_headers_are_rejected_before_payload_parsing(tmp_path, kind):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        header = tarfile.TarInfo("metadata")
        header.type = kind
        archive.addfile(header)
    data.seek(0)
    target = tmp_path / "unpack"
    target.mkdir()
    with pytest.raises(tool.ExportError, match="Unsupported archive member"):
        tool._extract(data, target, 1024)


def test_unsigned_export_refused(snapshot, signing_keys, tmp_path):
    (snapshot / "MANIFEST.json.slhdsa.sig").unlink()
    output = tmp_path / "backup.gpg"
    with pytest.raises(manifest.ManifestError):
        tool.export_snapshot(snapshot, output, signing_keys[1], PASSPHRASE)
    assert not output.exists()


def test_existing_output_is_preserved(snapshot, signing_keys, tmp_path):
    output = tmp_path / "backup.gpg"
    output.write_bytes(b"existing data")
    with pytest.raises(tool.ExportError):
        tool.export_snapshot(snapshot, output, signing_keys[1], PASSPHRASE)
    assert output.read_bytes() == b"existing data"


def test_output_cannot_modify_source_snapshot(snapshot, signing_keys):
    with pytest.raises(tool.ExportError):
        tool.export_snapshot(
            snapshot, snapshot / "backup.gpg", signing_keys[1], PASSPHRASE
        )


@pytest.mark.parametrize(
    "name,kind",
    [
        ("../escape", "file"),
        ("/absolute", "file"),
        ("link", "symlink"),
        ("hard", "hardlink"),
        ("pipe", "fifo"),
        ("a\\escape", "file"),
    ],
)
def test_unsafe_archives_are_refused(tmp_path, name, kind):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        member = tarfile.TarInfo(name)
        member.type = {
            "file": tarfile.REGTYPE,
            "symlink": tarfile.SYMTYPE,
            "hardlink": tarfile.LNKTYPE,
            "fifo": tarfile.FIFOTYPE,
        }[kind]
        member.linkname = "../../escape"
        archive.addfile(member)
    data.seek(0)
    target = tmp_path / "unpack"
    target.mkdir()
    with pytest.raises(tool.ExportError):
        tool._extract(data, target, 1024)


@pytest.mark.parametrize("passphrase", ["short", "long-enough\nwrong", "x" * 1025])
def test_bad_passphrases_do_not_create_export(
    snapshot, signing_keys, tmp_path, passphrase
):
    output = tmp_path / "backup.gpg"
    with pytest.raises(tool.ExportError):
        tool.export_snapshot(snapshot, output, signing_keys[1], passphrase)
    assert not output.exists()
