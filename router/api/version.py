#!/usr/bin/env python3

import os

from api.project_paths import PROJECT_ROOT

_DEFAULT_VERSION = "0.1.86"


def _system_conf_paths() -> list[str]:
    _repo_root = PROJECT_ROOT
    return [
        "/etc/gadnet/system.conf",
        "/opt/gadnet/config/system.conf",
        os.path.join(_repo_root, "config", "system.conf"),
        "./config/system.conf",
    ]


def _read_version_keys() -> dict[str, str]:
    wanted = {"GADNET_VERSION", "GADNET_FRONTEND_VERSION"}
    found: dict[str, str] = {}

    for config_path in _system_conf_paths():
        if not os.path.exists(config_path):
            continue
        try:
            with open(config_path, encoding="utf-8") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, value = line.split("=", 1)
                    key = key.strip().removeprefix("export ").strip()
                    if key not in wanted:
                        continue
                    value = value.strip()
                    if value.startswith(('"', "'")):
                        quote = value[0]
                        end = value.find(quote, 1)
                        value = value[1:end] if end != -1 else value[1:]
                    else:
                        comment = value.find(" #")
                        if comment != -1:
                            value = value[:comment].strip()
                    found[key] = value
        except OSError:
            continue
        break

    return found


_VERSIONS = _read_version_keys()

BACKEND_VERSION: str = _VERSIONS.get("GADNET_VERSION") or _DEFAULT_VERSION
FRONTEND_VERSION: str = _VERSIONS.get("GADNET_FRONTEND_VERSION") or _DEFAULT_VERSION

__all__ = ["BACKEND_VERSION", "FRONTEND_VERSION"]
