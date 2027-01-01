from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RPI_CONFIG = REPO_ROOT / "image" / "build-lib" / "rpi-configuration.sh"

KEX_LINE_RE = re.compile(
    r"^\s*KexAlgorithms\s+(?P<list>[A-Za-z0-9._@,+-]+)\s*$",
    re.MULTILINE,
)


def _extract_heredoc_kex_line() -> str:
    text = RPI_CONFIG.read_text(encoding="utf-8")
    assert "ssh_config.d/gadnet-pqc.conf" in text, (
        "PQC-A-ext T0-3 expected the heredoc emitting "
        "/etc/ssh/ssh_config.d/gadnet-pqc.conf, missing"
    )
    match = KEX_LINE_RE.search(text)
    assert match is not None, "KexAlgorithms line not found in the heredoc"
    return match.group("list")


def test_kex_line_starts_with_hybrid_pq_first():
    kex_list = _extract_heredoc_kex_line()
    tokens = kex_list.split(",")
    assert (
        tokens[0] == "mlkem768x25519-sha256"
    ), "T0-3: ML-KEM-768 + X25519 hybrid (OpenSSH 9.9+) must be first preference"
    assert (
        tokens[1] == "sntrup761x25519-sha512@openssh.com"
    ), "T0-3: NTRU Prime + X25519 hybrid (OpenSSH 8.5+) must be second preference"


def test_kex_line_ends_with_classical_fallback():
    kex_list = _extract_heredoc_kex_line()
    tokens = kex_list.split(",")
    assert (
        tokens[-1] == "curve25519-sha256"
    ), "T0-3: classical curve25519-sha256 must be the trailing fallback"


def test_kex_line_does_not_include_weak_kex():
    kex_list = _extract_heredoc_kex_line()
    weak = (
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group14-sha1",
    )
    for kex in weak:
        assert kex not in kex_list, f"Weak KEX {kex} must not appear in T0-3 config"


def test_pqc_config_file_targets_all_hosts():
    text = RPI_CONFIG.read_text(encoding="utf-8")
    snippet_start = text.find("ssh_config.d/gadnet-pqc.conf")
    assert snippet_start > 0
    snippet = text[snippet_start : snippet_start + 600]
    assert "Host *" in snippet, "T0-3: Host * must scope the KexAlgorithms preference"
