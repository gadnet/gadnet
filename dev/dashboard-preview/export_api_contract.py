from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = Path(__file__).resolve().parent / "api-contract.json"
PREFIX = "/admin/api"
METHODS = ("get", "post", "put", "patch", "delete")


def _load_test_environment() -> None:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if "gadnet_test_conftest" in sys.modules:
        return
    spec = importlib.util.spec_from_file_location(
        "gadnet_test_conftest", ROOT / "tests" / "conftest.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("tests/conftest.py not found")
    module = importlib.util.module_from_spec(spec)
    sys.modules["gadnet_test_conftest"] = module
    spec.loader.exec_module(module)


def _resolve(schema: dict[str, Any], components: dict[str, Any]) -> dict[str, Any]:
    seen = 0
    while "$ref" in schema and seen < 20:
        schema = components[schema["$ref"].rsplit("/", 1)[-1]]
        seen += 1
    return schema


def _enum_of(prop: dict[str, Any], components: dict[str, Any]) -> list[Any] | None:
    prop = _resolve(prop, components)
    if "enum" in prop:
        return list(prop["enum"])
    for key in ("anyOf", "oneOf"):
        values: list[Any] = []
        for option in prop.get(key, []):
            option = _resolve(option, components)
            if option.get("type") == "null":
                continue
            if "enum" not in option:
                return None
            values.extend(option["enum"])
        if values:
            return values
    return None


def _body_contract(
    operation: dict[str, Any], components: dict[str, Any]
) -> dict[str, Any] | None:
    content = (operation.get("requestBody") or {}).get("content") or {}
    schema = (content.get("application/json") or {}).get("schema")
    if not schema:
        return None
    schema = _resolve(schema, components)
    props = schema.get("properties")
    if props is None:
        return {"open": True}
    fields = {}
    for name, prop in sorted(props.items()):
        enum = _enum_of(prop, components)
        fields[name] = {"enum": enum} if enum is not None else {}
    return {
        "open": False,
        "fields": fields,
        "required": sorted(schema.get("required", [])),
    }


def build_contract() -> dict[str, Any]:
    _load_test_environment()
    from api.app_factory import create_app

    spec = create_app().openapi()
    components = (spec.get("components") or {}).get("schemas") or {}
    routes: dict[str, dict[str, Any]] = {}
    for path, item in sorted(spec.get("paths", {}).items()):
        if not path.startswith(PREFIX + "/"):
            continue
        for method in METHODS:
            operation = item.get(method)
            if not operation:
                continue
            params = operation.get("parameters") or []
            routes.setdefault(path[len(PREFIX) :], {})[method.upper()] = {
                "query": sorted(p["name"] for p in params if p.get("in") == "query"),
                "body": _body_contract(operation, components),
            }
    return {"prefix": PREFIX, "routes": routes}


def render(contract: dict[str, Any]) -> str:
    return json.dumps(contract, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> None:
    CONTRACT_PATH.write_text(render(build_contract()), encoding="utf-8", newline="\n")
    print(f"Wrote {CONTRACT_PATH}")


if __name__ == "__main__":
    main()
