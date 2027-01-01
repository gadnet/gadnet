from __future__ import annotations

import base64
import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest
from tests.unit.updates.test_keyset_models import slhdsa_spki

from api.updates.keyset import load_store, parse_keyset

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "image/build-lib/rpi-configuration.sh"
SEED = ROOT / "config/release-keys"
ANCHOR = ROOT / "config/release-public-key-slhdsa.pem"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("base64") is None,
    reason="needs bash and coreutils",
)


def _key_id(pem: Path) -> str:
    body = "".join(
        line for line in pem.read_text().splitlines() if not line.startswith("-----")
    )
    return "sha256:" + hashlib.sha256(base64.b64decode(body)).hexdigest()


def _seed(project: Path, anchor: Path, store: Path) -> subprocess.CompletedProcess:
    store.mkdir(parents=True, exist_ok=True)
    script = f"""
        info() {{ echo "INFO $*"; }}; warn() {{ echo "WARN $*"; }}
        error() {{ echo "ERROR $*"; }}
        PROJECT_ROOT='{project.as_posix()}'
        source '{SCRIPT.as_posix()}'
        seed_release_key_store '{anchor.as_posix()}' '{store.as_posix()}'
    """
    bash = shutil.which("bash") or "bash"
    return subprocess.run(
        [bash, "-c", script], capture_output=True, text=True, check=False
    )


def test_the_committed_seed_is_the_set_its_anchor_published() -> None:
    doc, error = parse_keyset((SEED / "keyset.json").read_bytes())
    assert doc is not None, error
    assert doc.current == _key_id(ANCHOR)
    assert (SEED / "keyset.json.slhdsa.sig").is_file()
    for entry in doc.keys:
        if entry.status in {"retired", "revoked"}:
            continue
        pem = SEED / f"{entry.id.split(':', 1)[1][:16]}.pem"
        assert _key_id(pem) == entry.id


def test_a_seeded_image_trusts_the_published_set_from_first_boot(
    tmp_path: Path,
) -> None:
    store = tmp_path / "etc/gadnet/release-keys"
    result = _seed(ROOT, ANCHOR, store)
    assert result.returncode == 0, result.stdout + result.stderr

    trust = load_store(store, ANCHOR)
    by_status = {key.status: key.id for key in trust.keys}
    doc, _ = parse_keyset((SEED / "keyset.json").read_bytes())
    assert doc is not None
    assert trust.sequence == doc.sequence
    assert by_status["current"] == _key_id(ANCHOR)
    successors = [e.id for e in doc.keys if e.status == "next"]
    if successors:
        assert by_status.get("next") == successors[0]
    usable = {key.id for key in trust.candidates(None)}
    for entry in doc.keys:
        if entry.status in {"retired", "revoked"}:
            assert entry.id not in usable


def _foreign_pem(path: Path) -> Path:
    body = base64.b64encode(slhdsa_spki(b"different anchor")).decode("ascii")
    path.write_text(f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n")
    return path


def test_a_seed_that_disagrees_with_the_anchor_stops_the_build(tmp_path: Path) -> None:
    wrong_anchor = _foreign_pem(tmp_path / "wrong-anchor.pem")
    result = _seed(ROOT, wrong_anchor, tmp_path / "store")
    assert result.returncode != 0
    assert "must change together" in result.stdout


def test_a_pem_that_is_not_the_key_its_name_claims_stops_the_build(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    shutil.copytree(SEED, project / "config/release-keys")
    seeded = next((project / "config/release-keys").glob("*.pem"))
    shutil.copy(seeded, project / "config/release-keys/0000000000000000.pem")
    result = _seed(project, ANCHOR, tmp_path / "store")
    assert result.returncode != 0
    assert "does not hold the key its name claims" in result.stdout


def test_no_seed_ships_an_empty_store(tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / "config").mkdir(parents=True)
    store = tmp_path / "store"
    result = _seed(project, ANCHOR, store)
    assert result.returncode == 0
    assert list(store.iterdir()) == []


@pytest.mark.parametrize("modified", ["keyset.json", "keyset.json.slhdsa.sig"])
def test_signature_must_authenticate_the_seed_before_install(
    tmp_path: Path, modified: str
) -> None:
    project = tmp_path / "project"
    shutil.copytree(SEED, project / "config/release-keys")
    path = project / "config/release-keys" / modified
    data = path.read_bytes()
    if modified.endswith(".sig"):
        data = bytes([data[0] ^ 1]) + data[1:]
    else:
        data += b" "
    path.write_bytes(data)
    store = tmp_path / "store"
    result = _seed(project, ANCHOR, store)
    assert result.returncode != 0
    assert "signature does not verify" in result.stdout
    assert list(store.iterdir()) == []
