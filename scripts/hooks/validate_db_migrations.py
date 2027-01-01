#!/usr/bin/env python3

import ast
import re
import sys
from pathlib import Path


def find_migration_files(directory: str = "migrations") -> list[Path]:
    migrations_dir = Path(directory)

    if not migrations_dir.exists():
        possible_dirs = [
            Path("router/api/migrations"),
            Path("api/migrations"),
            Path("alembic"),
            Path("db/migrations"),
            Path("database/migrations"),
        ]
        for dir_path in possible_dirs:
            if dir_path.exists():
                migrations_dir = dir_path
                break

    if not migrations_dir.exists():
        return []

    migration_files = []
    for pattern in ["*.py", "*.sql"]:
        migration_files.extend(migrations_dir.rglob(pattern))

    return migration_files


def validate_migration_naming(files: list[Path]) -> list[dict]:
    issues = []
    seen_numbers = {}

    patterns = [
        r"^\d{3}_\w+\.(py|sql)$",
        r"^\d{4}_\d{2}_\d{2}_\w+\.(py|sql)$",
        r"^[a-f0-9]{12}_\w+\.(py|sql)$",
        r"^V\d+__\w+\.sql$",
    ]

    for file_path in files:
        filename = file_path.name

        matches_pattern = any(re.match(pattern, filename) for pattern in patterns)

        if not matches_pattern and not filename.startswith("__"):
            issues.append(
                {
                    "file": str(file_path),
                    "issue": "Filename does not follow migration naming conventions",
                    "severity": "warning",
                }
            )

        match = re.match(r"^(\d+)_", filename)
        if match:
            number = match.group(1)
            if number in seen_numbers:
                issues.append(
                    {
                        "file": str(file_path),
                        "issue": f"Duplicate migration number {number} (also in {seen_numbers[number]})",
                        "severity": "error",
                    }
                )
            else:
                seen_numbers[number] = str(file_path)

    return issues


def check_migration_dependencies(files: list[Path]) -> list[dict]:
    issues = []
    migration_imports = {}

    for file_path in files:
        if file_path.suffix == ".py":
            try:
                with open(file_path, encoding="utf-8") as f:
                    content = f.read()

                if "depends_on" in content:
                    depends_match = re.search(
                        r'depends_on\s*=\s*[\'"]([^\'"]+)[\'"]', content
                    )
                    if depends_match:
                        migration_imports[file_path.name] = depends_match.group(1)

                if "revision" in content:
                    rev_match = re.search(
                        r'revision\s*=\s*[\'"]([^\'"]+)[\'"]', content
                    )
                    down_match = re.search(
                        r'down_revision\s*=\s*[\'"]([^\'"]+)[\'"]', content
                    )

                    if rev_match and down_match:
                        revision = rev_match.group(1)
                        down_revision = down_match.group(1)

                        migration_imports[revision] = down_revision

            except Exception as e:
                issues.append(
                    {
                        "file": str(file_path),
                        "issue": f"Could not parse migration file: {e}",
                        "severity": "warning",
                    }
                )

    for migration, dependency in migration_imports.items():
        if dependency in migration_imports:
            if migration_imports[dependency] == migration:
                issues.append(
                    {
                        "file": migration,
                        "issue": f"Circular dependency detected with {dependency}",
                        "severity": "error",
                    }
                )

    return issues


def validate_schema_consistency() -> list[dict]:
    issues = []

    models_dirs = [
        Path("api/models"),
        Path("router/api/core/models"),
        Path("models"),
        Path("app/models"),
    ]

    model_files = []
    for models_dir in models_dirs:
        if models_dir.exists():
            model_files.extend(models_dir.rglob("*.py"))

    if not model_files:
        issues.append(
            {
                "file": "N/A",
                "issue": "No model files found - cannot validate schema consistency",
                "severity": "info",
            }
        )
        return issues

    for model_file in model_files:
        try:
            with open(model_file, encoding="utf-8") as f:
                content = f.read()

            if "db.Column" in content or "models.Field" in content:
                if "# TODO: migrate" in content or "# FIXME: migration" in content:
                    issues.append(
                        {
                            "file": str(model_file),
                            "issue": "Found TODO/FIXME comment indicating pending migration",
                            "severity": "warning",
                        }
                    )

            deprecated_patterns = [
                (
                    r"db\.Column\(db\.DateTime,\s*default=datetime\.now\)",
                    "Use default=datetime.utcnow or func.now() instead of datetime.now",
                ),
                (
                    r"nullable=False.*default=None",
                    "Conflicting nullable=False with default=None",
                ),
            ]

            for pattern, message in deprecated_patterns:
                if re.search(pattern, content):
                    issues.append(
                        {
                            "file": str(model_file),
                            "issue": message,
                            "severity": "warning",
                        }
                    )

        except Exception as e:
            issues.append(
                {
                    "file": str(model_file),
                    "issue": f"Could not parse model file: {e}",
                    "severity": "warning",
                }
            )

    return issues


_UPGRADE_NAMES = {"upgrade", "migrate", "up"}
_DOWNGRADE_NAMES = {"downgrade", "rollback", "down"}


def _function_body_is_empty(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    body = list(func.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if not body:
        return True
    return all(isinstance(stmt, ast.Pass) for stmt in body)


def check_migration_rollback(files: list[Path]) -> list[dict]:
    issues = []

    for file_path in files:
        if file_path.suffix != ".py":
            continue

        try:
            with open(file_path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=str(file_path))
        except (OSError, SyntaxError) as e:
            issues.append(
                {
                    "file": str(file_path),
                    "issue": f"Could not parse migration file: {e}",
                    "severity": "warning",
                }
            )
            continue

        upgrade_fn = None
        downgrade_fn = None
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in _UPGRADE_NAMES and upgrade_fn is None:
                    upgrade_fn = node
                elif node.name in _DOWNGRADE_NAMES and downgrade_fn is None:
                    downgrade_fn = node

        if upgrade_fn is not None and downgrade_fn is None:
            issues.append(
                {
                    "file": str(file_path),
                    "issue": "Migration has upgrade but no downgrade/rollback method",
                    "severity": "warning",
                }
            )
            continue

        if downgrade_fn is not None and _function_body_is_empty(downgrade_fn):
            issues.append(
                {
                    "file": str(file_path),
                    "issue": "Migration has empty downgrade/rollback method",
                    "severity": "info",
                }
            )

    return issues


def main():
    print("Database Migration Validation")
    print("=" * 60)

    migration_files = find_migration_files()

    if not migration_files:
        print("\n⚠️  No migration files found")
        print(
            "Checked locations: migrations/, router/api/migrations/, api/migrations/, "
            "alembic/, db/migrations/, database/migrations/"
        )
        sys.exit(0)

    print(f"\nFound {len(migration_files)} migration file(s)")
    for file in migration_files[:5]:
        print(f"  - {file}")
    if len(migration_files) > 5:
        print(f"  ... and {len(migration_files) - 5} more")

    all_issues = []

    print("\nValidating naming conventions...")
    naming_issues = validate_migration_naming(migration_files)
    all_issues.extend(naming_issues)

    print("Checking migration dependencies...")
    dependency_issues = check_migration_dependencies(migration_files)
    all_issues.extend(dependency_issues)

    print("Validating schema consistency...")
    schema_issues = validate_schema_consistency()
    all_issues.extend(schema_issues)

    print("Checking rollback methods...")
    rollback_issues = check_migration_rollback(migration_files)
    all_issues.extend(rollback_issues)

    print("\n" + "=" * 60)
    print("VALIDATION RESULTS")
    print("=" * 60)

    if not all_issues:
        print("\n✅ All migration validations passed!")
        sys.exit(0)

    errors = [i for i in all_issues if i["severity"] == "error"]
    warnings = [i for i in all_issues if i["severity"] == "warning"]
    info = [i for i in all_issues if i["severity"] == "info"]

    if errors:
        print(f"\n❌ {len(errors)} ERROR(S):")
        for issue in errors:
            print(f"  - {issue['file']}")
            print(f"    {issue['issue']}")

    if warnings:
        print(f"\n⚠️  {len(warnings)} WARNING(S):")
        for issue in warnings[:5]:
            print(f"  - {issue['file']}")
            print(f"    {issue['issue']}")
        if len(warnings) > 5:
            print(f"  ... and {len(warnings) - 5} more")

    if info:
        print(f"\nℹ️  {len(info)} INFO:")
        for issue in info[:3]:
            print(f"  - {issue['file']}")
            print(f"    {issue['issue']}")
        if len(info) > 3:
            print(f"  ... and {len(info) - 3} more")

    if errors:
        print("\n❌ Migration validation failed!")
        sys.exit(1)
    else:
        print("\n✅ No critical migration issues found")
        sys.exit(0)


if __name__ == "__main__":
    main()
