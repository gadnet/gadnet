import gzip
import importlib.util
import io
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "scripts" / "tools" / "export_public_tree.py"
spec = importlib.util.spec_from_file_location("export_public_tree", TOOL)
assert spec and spec.loader
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

RULES = "# comment\ninternal\n!internal/keep\nnotes*\n"


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git = [
        "git",
        "-C",
        str(repo),
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.org",
    ]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    return repo


def test_only_committed_public_files_are_exported(tmp_path: Path) -> None:
    repo = _repo(
        tmp_path,
        {
            "README.md": "ok",
            "internal/report.md": "x",
            "internal/keep/a.json": "{}",
            "internals.py": "",
            "notes-2026.md": "x",
        },
    )
    (repo / "uncommitted.txt").write_text("x")
    output = tmp_path / "out"
    files = tool.export(repo, "HEAD", output, RULES)
    assert set(files) == {"README.md", "internal/keep/a.json", "internals.py"}
    assert not (output / "uncommitted.txt").exists()
    (output / ".git").mkdir()
    (output / "stale.txt").write_text("x")
    tool.export(repo, "HEAD", output, RULES)
    assert (output / ".git").is_dir() and not (output / "stale.txt").exists()


def test_a_rule_that_names_nothing_is_refused(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"README.md": "ok"})
    with pytest.raises(SystemExit, match="names nothing"):
        tool.export(repo, "HEAD", tmp_path / "out", "moved-away\n")


def test_a_foreign_directory_is_never_emptied(tmp_path: Path) -> None:
    (tmp_path / "mine.txt").write_text("x")
    with pytest.raises(SystemExit, match="not empty"):
        tool.clear(tmp_path)
    assert (tmp_path / "mine.txt").exists()


def test_findings_are_named_without_the_private_value(tmp_path: Path) -> None:
    key = "-----BEGIN " + "PRIVATE KEY-----\n" + "A" * 64
    files = {
        "key.txt": key,
        "placeholder.py": "-----BEGIN " + "PRIVATE KEY-----\\nFAKE",
        "token.txt": "gh" + "p_" + "a" * 36,
        "host.txt": "ssh root@198.51.100.7",
        "doc.md": "[gone](missing.md) [ok](key.txt#x) `[code](no.md)` [web](https://x)",
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    problems = tool.check(tmp_path, list(files), [b"198.51.100.7"])
    assert problems == [
        "key.txt: private_key",
        "token.txt: token",
        "host.txt: private value no. 1",
        "doc.md: broken link missing.md",
    ]


def test_env_values_count_as_private(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("JWT_SECRET_KEY='abcdefghijklmnop'\nCA_KEY_PATH=./ca/root_ca.key\n")
    assert tool.env_secrets(env) == [b"abcdefghijklmnop"]


def _tar(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


@pytest.mark.parametrize(
    "text",
    [b"02:00:5e:00:53:07", b"02-00-5E-00-53-07", b"0200.5e00.5307", b"02005E005307"],
)
def test_a_mac_address_is_found_however_it_is_written(text: bytes) -> None:
    assert tool.private_pattern(b"02:00:5E:00:53:07").search(b"x " + text)


@pytest.mark.parametrize(
    "text", [b"c:\\users\\ann", b"C:/Users/Ann", b"C:\\\\Users\\\\Ann"]
)
def test_a_path_is_found_however_it_is_written(text: bytes) -> None:
    assert tool.private_pattern(b"C:\\Users\\Ann").search(text)


def test_archives_are_opened(tmp_path: Path) -> None:
    inner = gzip.compress(_tar({"notes.txt": b"seen 02-00-5E-00-53-07"}))
    package = gzip.compress(_tar({"sig": b"x"})) + gzip.compress(
        _tar({"source.tar.gz": inner})
    )
    (tmp_path / "a.apk").write_bytes(package)
    (tmp_path / "broken.gz").write_bytes(b"\x1f\x8bnot really")
    found = tool.check(tmp_path, ["a.apk", "broken.gz"], [b"02:00:5e:00:53:07"])
    assert found[0] == "a.apk!source.tar.gz!: private value no. 1"
    assert "broken.gz: cannot be unpacked" in found[1] and len(found) == 2


def test_the_example_key_of_the_aws_manual_is_not_a_finding() -> None:
    assert not tool.find(b"AK" + b"IAIOSFODNN7EXAMPLE", [])
    assert tool.find(b"AK" + b"IAIOSFODNN7EXAMPLA", [])


def test_links_to_internal_files_become_text() -> None:
    text = (
        "| [docs/a.md](docs/a.md) | x |\n| [b](b.md) | x |\n"
        "See [the guide](docs/a.md#part) and [site](https://x.org/docs/).\n"
    )
    assert tool.unlink_excluded("README.md", text, ["docs"], []) == (
        "| [b](b.md) | x |\nSee the guide and [site](https://x.org/docs/).\n"
    )
    assert tool.unlink_excluded("s/R.md", "[g](../docs/a.md)", ["docs"], []) == "g"
