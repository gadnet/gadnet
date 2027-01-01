from __future__ import annotations

from pathlib import Path

_SYSCTL_D = Path(__file__).resolve().parents[2] / "router" / "system" / "sysctl.d"


def _effective() -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for conf in sorted(_SYSCTL_D.glob("*.conf")):
        for raw in conf.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            key, sep, value = line.partition("=")
            assert sep, f"{conf.name}: not a sysctl assignment: {raw!r}"
            out[key.strip().lstrip("-")] = (value.strip(), conf.name)
    return out


def test_default_qdisc_is_fq_codel() -> None:
    value, _ = _effective()["net.core.default_qdisc"]
    assert value == "fq_codel"


def test_no_key_is_set_twice_with_different_values() -> None:
    seen: dict[str, tuple[str, str]] = {}
    for conf in sorted(_SYSCTL_D.glob("*.conf")):
        for raw in conf.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            key, _, value = (p.strip() for p in line.partition("="))
            if key in seen:
                assert seen[key][0] == value, (
                    f"{key} is {seen[key][0]} in {seen[key][1]} "
                    f"but {value} in {conf.name}"
                )
            seen[key] = (value, conf.name)
