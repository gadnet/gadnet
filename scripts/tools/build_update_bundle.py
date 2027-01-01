#!/usr/bin/env python3

from pathlib import Path
from runpy import run_path

if __name__ == "__main__":
    entrypoint = (
        Path(__file__).resolve().parents[2] / "release/ota/build_update_bundle.py"
    )
    run_path(str(entrypoint), run_name="__main__")
