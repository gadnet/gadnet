"""Render every nftables scenario to files for the container check.

Each ``tests/nft_scenarios/scenario_*.py`` exposes ``SCENARIOS``: a list of
``(name, async_callable)``. The callable drives real application code (an
``apply_*`` function, a manager method) with ``FIREWALL_BACKEND=nftables``;
every transaction it would send to ``gadnet-priv.sh nft_apply`` is captured
and written to ``<out>/<module>__<name>.nft``. ``nft-container-check.sh`` then
loads the boot skeleton and pushes each file through the real wrapper and the
real ``nft`` in an Alpine container - so a scenario proves both that the
wrapper's validator accepts the text and that nft can parse and load it.

Usage: python scripts/dev/nft_render_scenarios.py <out-dir> [module-substring]
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("ZT_ENVIRONMENT", "development")


async def _run(out: Path, only: str | None) -> int:
    import tests.conftest  # noqa: F401

    from api.core import config as cfg
    from api.network.netfilter import nft

    cfg.SYSTEM_CONFIG["FIREWALL_BACKEND"] = "nftables"
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.nft"):
        stale.unlink()

    failures = 0
    written = 0
    for path in sorted((ROOT / "tests" / "nft_scenarios").glob("scenario_*.py")):
        if only and only not in path.stem:
            continue
        spec = importlib.util.spec_from_file_location(path.stem, path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception:  # noqa: BLE001
            print(f"IMPORT FAIL {path.name}\n{traceback.format_exc()}")
            failures += 1
            continue
        for name, fn in getattr(module, "SCENARIOS", []):
            with nft.capture() as rec:
                try:
                    await fn()
                except Exception:  # noqa: BLE001
                    print(f"RUN FAIL {path.stem}::{name}\n{traceback.format_exc()}")
                    failures += 1
                    continue
            if not rec.scripts:
                print(f"EMPTY {path.stem}::{name} (no transaction captured)")
                failures += 1
                continue
            target = out / f"{path.stem}__{name}.nft"
            target.write_text(rec.text, encoding="utf-8", newline="\n")
            written += 1
    print(f"rendered {written} scenario(s), {failures} failure(s) -> {out}")
    return 1 if failures else 0


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    only = sys.argv[2] if len(sys.argv) > 2 else None
    return asyncio.run(_run(Path(sys.argv[1]), only))


if __name__ == "__main__":
    sys.exit(main())
