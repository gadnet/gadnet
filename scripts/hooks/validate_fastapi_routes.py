#!/usr/bin/env python3

import ast
import sys
from pathlib import Path


def find_python_files(directory: str) -> list[Path]:
    path = Path(directory)
    return list(path.rglob("*.py"))


def extract_routes(file_path: Path) -> list[dict]:
    routes = []

    try:
        with open(file_path, encoding="utf-8") as f:
            tree = ast.parse(f.read())

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Attribute):
                        if (
                            hasattr(decorator.value, "id")
                            and decorator.value.id in ["router", "app"]
                            and decorator.attr
                            in [
                                "get",
                                "post",
                                "put",
                                "delete",
                                "patch",
                                "options",
                                "head",
                            ]
                        ):

                            route_info = {
                                "file": str(file_path),
                                "function": node.name,
                                "method": decorator.attr.upper(),
                                "line": node.lineno,
                                "has_docstring": ast.get_docstring(node) is not None,
                            }

                            if decorator.args and isinstance(
                                decorator.args[0], ast.Constant
                            ):
                                route_info["path"] = decorator.args[0].value

                            routes.append(route_info)

                    elif isinstance(decorator, ast.Call) and isinstance(
                        decorator.func, ast.Attribute
                    ):
                        if (
                            hasattr(decorator.func.value, "id")
                            and decorator.func.value.id in ["router", "app"]
                            and decorator.func.attr
                            in [
                                "get",
                                "post",
                                "put",
                                "delete",
                                "patch",
                                "options",
                                "head",
                            ]
                        ):

                            route_info = {
                                "file": str(file_path),
                                "function": node.name,
                                "method": decorator.func.attr.upper(),
                                "line": node.lineno,
                                "has_docstring": ast.get_docstring(node) is not None,
                            }

                            if decorator.args and isinstance(
                                decorator.args[0], ast.Constant
                            ):
                                route_info["path"] = decorator.args[0].value

                            routes.append(route_info)

    except Exception as e:
        print(f"Error parsing {file_path}: {e}", file=sys.stderr)

    return routes


def validate_routes(routes: list[dict]) -> dict:
    issues = {
        "duplicates": [],
        "missing_docs": [],
        "naming_issues": [],
        "total_routes": len(routes),
    }

    path_map = {}
    for route in routes:
        if "path" in route:
            key = f"{route['method']}:{route['path']}"
            if key in path_map:
                issues["duplicates"].append(
                    {
                        "path": route["path"],
                        "method": route["method"],
                        "files": [path_map[key]["file"], route["file"]],
                    }
                )
            else:
                path_map[key] = route

    for route in routes:
        if not route["has_docstring"]:
            issues["missing_docs"].append(
                {
                    "file": route["file"],
                    "function": route["function"],
                    "line": route["line"],
                }
            )

    for route in routes:
        func_name = route["function"]
        if not func_name.islower() or "-" in func_name:
            issues["naming_issues"].append(
                {
                    "file": route["file"],
                    "function": func_name,
                    "line": route["line"],
                    "reason": "Function name should be in snake_case",
                }
            )

    return issues


def main():
    api_dir = Path(__file__).resolve().parents[2] / "router/api"

    if not api_dir.exists():
        print(f"Error: API directory not found at {api_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"Validating FastAPI routes in: {api_dir}")

    python_files = find_python_files(api_dir)
    print(f"Found {len(python_files)} Python files")

    all_routes = []
    for file_path in python_files:
        routes = extract_routes(file_path)
        all_routes.extend(routes)

    print(f"Found {len(all_routes)} route definitions")

    issues = validate_routes(all_routes)

    print("\n" + "=" * 60)
    print("VALIDATION RESULTS")
    print("=" * 60)

    print(f"\nTotal routes found: {issues['total_routes']}")

    if issues["duplicates"]:
        print(f"\n❌ Found {len(issues['duplicates'])} duplicate route(s):")
        for dup in issues["duplicates"]:
            print(f"  - {dup['method']} {dup['path']}")
            for file in dup["files"]:
                print(f"    • {file}")
    else:
        print("\n✅ No duplicate routes found")

    if issues["missing_docs"]:
        print(
            f"\n⚠️  Found {len(issues['missing_docs'])} route(s) without documentation:"
        )
        for doc in issues["missing_docs"][:5]:
            print(f"  - {doc['function']} in {doc['file']}:{doc['line']}")
        if len(issues["missing_docs"]) > 5:
            print(f"  ... and {len(issues['missing_docs']) - 5} more")
    else:
        print("\n✅ All routes have documentation")

    if issues["naming_issues"]:
        print(f"\n⚠️  Found {len(issues['naming_issues'])} naming convention issue(s):")
        for naming in issues["naming_issues"][:5]:
            print(f"  - {naming['function']} in {naming['file']}:{naming['line']}")
            print(f"    Reason: {naming['reason']}")
        if len(issues["naming_issues"]) > 5:
            print(f"  ... and {len(issues['naming_issues']) - 5} more")
    else:
        print("\n✅ All routes follow naming conventions")

    if issues["duplicates"]:
        print("\n❌ Validation failed: duplicate routes found")
        sys.exit(1)

    print("\n✅ Route validation passed!")
    sys.exit(0)


if __name__ == "__main__":
    main()
