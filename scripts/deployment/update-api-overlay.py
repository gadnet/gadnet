#!/usr/bin/env python3

import argparse
import os
import shutil
import sys
import tarfile
import tempfile
from datetime import datetime
from pathlib import Path, PurePosixPath

GADNET_UID = 1000
GADNET_GID = 1000
GADNET_USER = "gadnet"
GADNET_GROUP = "gadnet"


class Colors:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    BLUE = "\033[0;34m"
    NC = "\033[0m"

    @classmethod
    def disable(cls):
        cls.RED = cls.GREEN = cls.YELLOW = cls.BLUE = cls.NC = ""


if not sys.stdout.isatty():
    Colors.disable()


def _ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(message: str) -> None:
    print(f"{Colors.BLUE}[{_ts()}]{Colors.NC} {message}")


def log_success(message: str) -> None:
    print(f"{Colors.GREEN}[{_ts()}] OK{Colors.NC} {message}")


def log_warning(message: str) -> None:
    print(f"{Colors.YELLOW}[{_ts()}] !{Colors.NC} {message}")


def log_error(message: str) -> None:
    print(f"{Colors.RED}[{_ts()}] X{Colors.NC} {message}", file=sys.stderr)


def find_api_source(project_root: Path) -> Path:
    for source in (project_root / "router/api", project_root / "api"):
        if (source / "main.py").is_file():
            return source
    raise FileNotFoundError(f"Could not find API sources under {project_root}")


def find_project_root() -> Path:
    script_dir = Path(__file__).resolve().parent

    for parent in [script_dir, script_dir.parent, script_dir.parent.parent]:
        if (parent / "requirements.txt").is_file():
            try:
                find_api_source(parent)
            except FileNotFoundError:
                continue
            return parent

    cwd = Path.cwd()
    find_api_source(cwd)
    return cwd


def find_overlay_file(drive: str) -> Path:
    if not drive.endswith("\\") and not drive.endswith("/"):
        drive = drive + "\\"

    overlay_path = Path(drive) / "gadnet.apkovl.tar.gz"

    if not overlay_path.exists():
        raise FileNotFoundError(f"Overlay file not found: {overlay_path}")

    return overlay_path


def validate_overlay(overlay_path: Path) -> bool:
    log("Validating overlay structure...")

    required_paths = ("opt/gadnet", "etc/")
    expected_paths = ("opt/gadnet/api", "opt/gadnet/scripts")

    try:
        with tarfile.open(overlay_path, "r:gz") as tar:
            names = tar.getnames()

            missing_required = [
                p
                for p in required_paths
                if not any(n == p.rstrip("/") or n.startswith(p) for n in names)
            ]
            if missing_required:
                log_error(
                    "Overlay is missing required paths "
                    f"{missing_required} — not a GADNET image"
                )
                return False

            missing_expected = [
                p
                for p in expected_paths
                if not any(n == p or n.startswith(p + "/") for n in names)
            ]
            for path in missing_expected:
                log_warning(f"Overlay is missing expected path '{path}' — will create")

            log_success(
                f"Overlay validated: {len(names)} entries, "
                f"missing_expected={missing_expected or 'none'}"
            )
            return True

    except tarfile.TarError as e:
        log_error(f"Failed to read overlay: {e}")
        return False


def create_backup(overlay_path: Path) -> Path:
    backup_path = overlay_path.parent / (overlay_path.name + ".backup")

    log(f"Creating backup: {backup_path.name}")
    shutil.copy2(overlay_path, backup_path)
    log_success(f"Backup created: {backup_path}")

    return backup_path


def convert_line_endings(file_path: Path) -> bool:
    try:
        with open(file_path, "rb") as f:
            content = f.read()

        if b"\r\n" in content:
            content = content.replace(b"\r\n", b"\n")
            with open(file_path, "wb") as f:
                f.write(content)
            return True
        return False
    except (OSError, UnicodeDecodeError) as e:
        log_warning(f"convert_line_endings({file_path}): {e}")
        return False


def _safe_extract_filter(
    member: tarfile.TarInfo, dest_path: str
) -> tarfile.TarInfo | None:
    name = member.name

    if name.startswith("/") or ".." in PurePosixPath(name).parts:
        log_warning(f"Rejecting unsafe tar entry (path traversal): {name!r}")
        return None

    try:
        dest_root = Path(dest_path).resolve()
        target_abs = (dest_root / name).resolve()
        target_abs.relative_to(dest_root)
    except (OSError, ValueError):
        log_warning(f"Rejecting tar entry that escapes destination: {name!r}")
        return None

    if member.islnk() or member.issym():
        target = member.linkname
        if target.startswith("/") or ".." in PurePosixPath(target).parts:
            log_warning(
                f"Rejecting unsafe tar symlink/hardlink: {name!r} -> {target!r}"
            )
            return None
    return member


def clean_python_cache(directory: Path) -> int:
    count = 0

    for cache_dir in directory.rglob("__pycache__"):
        shutil.rmtree(cache_dir, ignore_errors=True)
        count += 1

    for pattern in ["*.pyc", "*.pyo"]:
        for pyc_file in directory.rglob(pattern):
            pyc_file.unlink(missing_ok=True)
            count += 1

    return count


def update_api_in_overlay(overlay_path: Path, api_source: Path, temp_dir: Path) -> Path:
    extract_dir = temp_dir / "overlay"
    extract_dir.mkdir(parents=True, exist_ok=True)

    log("Extracting overlay...")
    with tarfile.open(overlay_path, "r:gz") as tar:
        tar.extractall(extract_dir, filter=_safe_extract_filter)
    log_success("Overlay extracted")

    old_api_path = extract_dir / "opt" / "gadnet" / "api"
    if old_api_path.exists():
        log("Removing old api folder...")
        shutil.rmtree(old_api_path)
        log_success("Old api folder removed")

    log(f"Copying new api from {api_source}...")
    new_api_path = extract_dir / "opt" / "gadnet" / "api"
    shutil.copytree(api_source, new_api_path)
    log_success(f"New api copied ({sum(1 for _ in new_api_path.rglob('*'))} files)")

    log("Cleaning Python cache...")
    cleaned = clean_python_cache(new_api_path)
    if cleaned > 0:
        log_success(f"Cleaned {cleaned} cache files/directories")

    log("Converting line endings CRLF -> LF...")
    converted = 0
    text_extensions = {
        ".py",
        ".sh",
        ".yaml",
        ".yml",
        ".json",
        ".html",
        ".css",
        ".js",
        ".txt",
        ".md",
        ".conf",
    }
    for file_path in new_api_path.rglob("*"):
        if file_path.is_file() and file_path.suffix.lower() in text_extensions:
            if convert_line_endings(file_path):
                converted += 1
    if converted > 0:
        log_success(f"Converted {converted} files")

    log("Creating new overlay archive...")
    new_overlay_path = temp_dir / "gadnet.apkovl.tar.gz"

    with tarfile.open(new_overlay_path, "w:gz") as tar:
        for item in extract_dir.rglob("*"):
            arcname = str(item.relative_to(extract_dir)).replace("\\", "/")

            if item.is_symlink():
                info = tarfile.TarInfo(name=arcname)
                info.type = tarfile.SYMTYPE
                info.linkname = os.readlink(item)
                info.mode = 0o777
                tar.addfile(info)
                continue

            info = tar.gettarinfo(item, arcname=arcname)

            if item.is_dir():
                info.mode = 0o755
            elif item.suffix == ".sh" or item.name.startswith("first-boot"):
                info.mode = 0o755
            elif item.is_file():
                info.mode = 0o644

            if "opt/gadnet/api" in arcname:
                info.uid = GADNET_UID
                info.gid = GADNET_GID
                info.uname = GADNET_USER
                info.gname = GADNET_GROUP

            if item.is_file():
                with open(item, "rb") as f:
                    tar.addfile(info, f)
            else:
                tar.addfile(info)

    log_success(f"New overlay created: {new_overlay_path}")
    return new_overlay_path


def replace_overlay(original_path: Path, new_path: Path) -> None:
    log("Replacing overlay file...")

    orig_size = original_path.stat().st_size
    new_size = new_path.stat().st_size

    shutil.move(str(new_path), str(original_path))

    size_diff = new_size - orig_size
    diff_str = f"+{size_diff}" if size_diff > 0 else str(size_diff)

    log_success(f"Overlay replaced: {orig_size:,} -> {new_size:,} bytes ({diff_str})")


def main():
    parser = argparse.ArgumentParser(
        description="Update /api folder in GADNET Alpine LBU overlay",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s D:\\                    Update overlay on drive D:
  %(prog)s --drive E:             Update overlay on drive E:
  %(prog)s D:\\ --no-backup        Update without creating backup
  %(prog)s D:\\ --api-source /path  Use custom api source

The script modifies ONLY the /opt/gadnet/api folder in the overlay.
System configuration, certificates, and other data are NOT changed.
""",
    )

    parser.add_argument(
        "drive", nargs="?", help="Drive letter where SD card is mounted (e.g., D:\\)"
    )
    parser.add_argument(
        "--drive", "-d", dest="drive_opt", help="Drive letter (alternative syntax)"
    )
    parser.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip creating backup of original overlay",
    )
    parser.add_argument(
        "--api-source",
        type=Path,
        help="Path to api source folder (default: auto-detect from project)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Show verbose output"
    )

    args = parser.parse_args()

    drive = args.drive or args.drive_opt
    if not drive:
        parser.error("Drive letter is required (e.g., D:\\ or --drive E:)")

    print()
    print("=" * 50)
    print("   GADNET API Overlay Update")
    print("=" * 50)
    print()

    try:
        if args.api_source:
            api_source = args.api_source
            if not api_source.is_dir():
                log_error(f"API source not found: {api_source}")
                return 1
        else:
            project_root = find_project_root()
            api_source = find_api_source(project_root)
            log(f"Project root: {project_root}")

        log(f"API source: {api_source}")

        overlay_path = find_overlay_file(drive)
        log(f"Overlay file: {overlay_path}")

        if not validate_overlay(overlay_path):
            log_error("Overlay validation failed")
            return 1

        if not args.no_backup:
            create_backup(overlay_path)
        else:
            log_warning("Skipping backup (--no-backup specified)")

        with tempfile.TemporaryDirectory(prefix="gadnet-update-") as temp_dir:
            temp_path = Path(temp_dir)

            new_overlay = update_api_in_overlay(overlay_path, api_source, temp_path)

            replace_overlay(overlay_path, new_overlay)

        print()
        print("=" * 50)
        log_success("API update completed successfully!")
        print("=" * 50)
        print()
        print("Next steps:")
        print("  1. Safely eject the SD card from your computer")
        print("  2. Insert the SD card into Raspberry Pi")
        print("  3. Power on the Raspberry Pi")
        print("  4. System will start with updated API code")
        print()
        print("To verify after boot:")
        print("  rc-service gadnet status")
        print("  tail -f /var/log/gadnet/gadnet.log")
        print("  curl -k https://localhost:8443/health")
        print()

        return 0

    except FileNotFoundError as e:
        log_error(str(e))
        return 1
    except Exception as e:
        log_error(f"Unexpected error: {e}")
        if args.verbose:
            import traceback

            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
