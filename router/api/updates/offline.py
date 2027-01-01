from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import shutil
import tarfile
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .models import DesktopTool, Manifest, Release, ReleaseImage

logger = logging.getLogger(__name__)

OFFER_FILE = "offline-offer.json"

_TEMPLATES = Path(__file__).resolve().parent.parent / "templates"
_LOGO = (
    Path(__file__).resolve().parent.parent
    / "static"
    / "images"
    / "gadnet-logo-192x192.png"
)

GUIDE_SYSTEMS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("windows", "Windows", ("windows-amd64", "windows-arm64")),
    ("macos", "macOS", ("macos-arm64", "macos-amd64")),
    ("linux", "Linux", ("linux-amd64", "linux-arm64")),
)


@dataclass(frozen=True)
class OfflineOffer:

    version: str
    channel: str
    manifest_url: str
    image: ReleaseImage | None
    tools: list[DesktopTool] = field(default_factory=list)
    saved_at: str = ""

    def tool_for(self, platform: str) -> DesktopTool | None:
        return next((t for t in self.tools if t.platform == platform), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "channel": self.channel,
            "manifest_url": self.manifest_url,
            "image": self.image.model_dump() if self.image else None,
            "tools": [t.model_dump() for t in self.tools],
            "saved_at": self.saved_at,
        }


def offer_from_manifest(
    release: Release, manifest: Manifest, manifest_url: str
) -> OfflineOffer:
    return OfflineOffer(
        version=release.version,
        channel=manifest.channel,
        manifest_url=manifest_url,
        image=release.image,
        tools=manifest.valid_tools(),
        saved_at=datetime.now(UTC).isoformat(),
    )


def save_offer(staging_dir: str | Path, offer: OfflineOffer | None) -> None:
    path = Path(staging_dir) / OFFER_FILE
    try:
        if offer is None:
            path.unlink(missing_ok=True)
            remove_packages(staging_dir)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(
            dir=str(path.parent), prefix=".offline-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(offer.to_dict(), handle, indent=2, sort_keys=True)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    except OSError:
        logger.warning(
            "Could not record the offline update offer at %s", path, exc_info=True
        )


def load_offer(
    staging_dir: str | Path, *, require_valid: bool = False
) -> OfflineOffer | None:
    path = Path(staging_dir) / OFFER_FILE
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Offline offer must be a JSON object")
        image = raw.get("image")
        tools = []
        for entry in raw.get("tools") or []:
            try:
                tools.append(DesktopTool.model_validate(entry))
            except ValueError:
                continue
        return OfflineOffer(
            version=str(raw["version"]),
            channel=str(raw["channel"]),
            manifest_url=str(raw["manifest_url"]),
            image=ReleaseImage.model_validate(image) if image else None,
            tools=tools,
            saved_at=str(raw.get("saved_at") or ""),
        )
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        if require_valid:
            raise
        logger.warning(
            "Ignoring an unreadable offline update offer at %s", path, exc_info=True
        )
        return None


@lru_cache(maxsize=1)
def _logo_data_uri() -> str:
    try:
        return "data:image/png;base64," + base64.b64encode(_LOGO.read_bytes()).decode(
            "ascii"
        )
    except OSError:
        return ""


def _environment() -> Environment:
    from api.i18n import _

    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )

    def translate(message: str, **params: object) -> str:
        text = _(message)
        for key, value in params.items():
            text = text.replace("{" + key + "}", str(value))
        return text

    env.globals["_"] = translate
    return env


def _size_label(size: int | None) -> str:
    if not size:
        return ""
    return (
        f"{size / (1024 * 1024 * 1024):.1f} GB"
        if size >= 1 << 30
        else f"{size // (1024 * 1024)} MB"
    )


def render_guide(
    offer: OfflineOffer,
    *,
    installed_version: str,
    hostname: str,
    language: str = "en",
) -> str:
    systems = []
    for key, label, platforms in GUIDE_SYSTEMS:
        found = [t for t in (offer.tool_for(p) for p in platforms) if t is not None]
        systems.append(
            {
                "key": key,
                "label": label,
                "tools": {t.platform: t.sha256 for t in found},
            }
        )
    return (
        _environment()
        .get_template("offline_update_guide.html")
        .render(
            language=language,
            hostname=hostname,
            installed_version=installed_version,
            target_version=offer.version,
            image_size=_size_label(offer.image.size if offer.image else None),
            image_available=offer.image is not None,
            tool_version=offer.tools[0].version if offer.tools else "",
            systems=systems,
            logo=_logo_data_uri(),
            generated=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        )
    )


PACKAGE_SUBDIR = "offline"
PACKAGE_STATE = "state.json"
PACKAGE_EXT = ".gadnet-package"
PACKAGE_MAGIC = b"GADNETPK"
TOOL_PLATFORMS = (
    "windows-amd64",
    "windows-arm64",
    "macos-arm64",
    "macos-amd64",
    "linux-amd64",
    "linux-arm64",
)
_BMAP_MAX_BYTES = 16 * 1024 * 1024
_BLOCK = 512
_STREAM_CHUNK = 1024 * 1024
_TRAILER_SIZE = 24


def package_dir(staging_dir: str | Path, version: str) -> Path:
    return Path(staging_dir) / PACKAGE_SUBDIR / version


def _image_name(version: str) -> str:
    return f"gadnet-{version}.img.gz"


def _bmap_name(version: str) -> str:
    return f"gadnet-{version}.bmap"


def _tool_file(platform: str) -> str:
    suffix = ".exe" if platform.startswith("windows") else ""
    return f"gadnet-card-updater-{platform}{suffix}"


def remove_packages(staging_dir: str | Path, keep: str | None = None) -> None:
    root = Path(staging_dir) / PACKAGE_SUBDIR
    if not root.is_dir():
        return
    for child in root.iterdir():
        if child.name != keep:
            shutil.rmtree(child, ignore_errors=True)


_progress: dict[str, Any] = {"version": None, "done": 0, "total": 0}
_task: asyncio.Task[None] | None = None


def _write_state(directory: Path, state: dict[str, Any]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    tmp = directory / (PACKAGE_STATE + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, directory / PACKAGE_STATE)


def _read_state(
    directory: Path, *, require_valid: bool = False
) -> dict[str, Any] | None:
    try:
        data = json.loads((directory / PACKAGE_STATE).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Offline package state must be a JSON object")
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        if require_valid:
            raise
        return None
    return data


def _download_total(offer: OfflineOffer) -> int:
    image = offer.image.size if offer.image else 0
    return image + sum(t.size for t in offer.tools)


def package_status(
    staging_dir: str | Path, offer: OfflineOffer | None, *, require_valid: bool = False
) -> dict[str, Any]:
    if offer is None or offer.image is None:
        return {"state": "unavailable"}
    directory = package_dir(staging_dir, offer.version)
    running = _task is not None and not _task.done()
    if running and _progress["version"] == offer.version:
        return {
            "state": "preparing",
            "version": offer.version,
            "done": _progress["done"],
            "total": _progress["total"],
        }
    state = _read_state(directory, require_valid=require_valid)
    if state is None:
        return {
            "state": "none",
            "version": offer.version,
            "total": _download_total(offer),
        }
    if state.get("state") == "preparing":
        state = {"state": "failed", "error": "interrupted - prepare the package again"}
    out: dict[str, Any] = {"state": state.get("state"), "version": offer.version}
    platforms = [
        p for p in TOOL_PLATFORMS if (directory / "tools" / _tool_file(p)).is_file()
    ]
    if out["state"] == "ready":
        out["platforms"] = platforms
        out["package_size"] = (
            _payload_size(_members(directory, offer.version)) + _TRAILER_SIZE
        )
    else:
        out["error"] = state.get("error", "")
        out["programs"] = platforms
    return out


def start_preparation(staging_dir: str | Path, offer: OfflineOffer) -> bool:
    global _task
    if _task is not None and not _task.done():
        return False
    _progress.update(version=offer.version, done=0, total=_download_total(offer))
    _task = asyncio.get_running_loop().create_task(_prepare(Path(staging_dir), offer))
    return True


async def _prepare(staging: Path, offer: OfflineOffer) -> None:
    from api.core.config import get_config

    from . import keyset
    from .manifest import UpdateClient

    directory = package_dir(staging, offer.version)
    remove_packages(staging, keep=offer.version)
    started = datetime.now(UTC).isoformat()
    _write_state(directory, {"state": "preparing", "started": started})
    cfg = get_config().updates
    image = offer.image
    done_before = 0

    def progress(done: int) -> None:
        _progress["done"] = done_before + done

    try:
        if image is None or not image.bmap_path or not image.bmap_sha256:
            raise RuntimeError(
                "the release publishes no SD-card image with a block map"
            )
        when = keyset.trustworthy_now(datetime.now(UTC), Path(cfg.PUBKEY_PATH))
        store = keyset.load_store(Path(cfg.KEYSET_DIR), Path(cfg.PUBKEY_PATH), now=when)
        async with UpdateClient(
            manifest_url=cfg.MANIFEST_URL,
            pubkey_path=cfg.PUBKEY_PATH,
            allow_private_mirror=cfg.ALLOW_PRIVATE_MIRROR,
            device_cert_path=cfg.DEVICE_CERT_PATH,
            device_key_path=cfg.DEVICE_KEY_PATH,
            trust_store=store,
            verify_when=when,
            max_keys=cfg.KEYSET_MAX_KEYS,
            keyset_filename=cfg.KEYSET_FILENAME,
        ) as client:
            doc = await client.fetch_manifest_document()
            current = Manifest.model_validate_json(doc.payload)
            match = next(
                (r for r in current.releases if r.version == offer.version), None
            )
            if (
                match is None
                or match.image is None
                or match.image.sha256 != image.sha256
            ):
                raise RuntimeError(
                    "the release list changed - check for updates and prepare again"
                )
            (directory / "manifest.json").write_bytes(doc.payload)
            (directory / "manifest.json.slhdsa.sig").write_bytes(doc.signature)
            try:
                ks = await client.fetch_keyset()
                (directory / "keyset.json").write_bytes(ks.payload)
                (directory / "keyset.json.slhdsa.sig").write_bytes(ks.signature)
            except Exception:  # noqa: BLE001
                logger.info("No key set for the offline package", exc_info=True)
            (directory / "tools").mkdir(exist_ok=True)
            for tool in offer.tools:
                await client.download_artifact(
                    tool.path,
                    tool.sha256,
                    tool.size,
                    directory / "tools" / _tool_file(tool.platform),
                    progress,
                )
                done_before += tool.size
            await client.download_artifact(
                image.bmap_path,
                image.bmap_sha256,
                _BMAP_MAX_BYTES,
                directory / _bmap_name(offer.version),
                exact_size=False,
            )
            await client.download_artifact(
                image.path,
                image.sha256,
                image.size,
                directory / _image_name(offer.version),
                progress,
            )
        _write_state(
            directory, {"state": "ready", "finished": datetime.now(UTC).isoformat()}
        )
        logger.info(
            "Offline update package for %s ready in %s", offer.version, directory
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Offline update package for %s failed: %s", offer.version, exc)
        for leftover in directory.rglob("*.part"):
            leftover.unlink(missing_ok=True)
        _write_state(directory, {"state": "failed", "error": str(exc)})


def _package_json(version: str, keyset_present: bool) -> bytes:
    return json.dumps(
        {
            "schema": 1,
            "version": version,
            "image": _image_name(version),
            "bmap": _bmap_name(version),
            "manifest": "manifest.json",
            "keyset": "keyset.json" if keyset_present else "",
        },
        sort_keys=True,
    ).encode("utf-8")


def _members(directory: Path, version: str) -> list[tuple[str, bytes | Path]]:
    keyset_present = (directory / "keyset.json").is_file() and (
        directory / "keyset.json.slhdsa.sig"
    ).is_file()
    members: list[tuple[str, bytes | Path]] = [
        ("package.json", _package_json(version, keyset_present)),
        ("manifest.json", directory / "manifest.json"),
        ("manifest.json.slhdsa.sig", directory / "manifest.json.slhdsa.sig"),
    ]
    if keyset_present:
        members += [
            ("keyset.json", directory / "keyset.json"),
            ("keyset.json.slhdsa.sig", directory / "keyset.json.slhdsa.sig"),
        ]
    members += [
        (_bmap_name(version), directory / _bmap_name(version)),
        (_image_name(version), directory / _image_name(version)),
    ]
    return members


def _member_size(data: bytes | Path) -> int:
    return len(data) if isinstance(data, bytes) else data.stat().st_size


def _padded(n: int) -> int:
    return -(-n // _BLOCK) * _BLOCK


def _payload_size(members: list[tuple[str, bytes | Path]]) -> int:
    return sum(_BLOCK + _padded(_member_size(d)) for _, d in members) + 2 * _BLOCK


def _tar_header(name: str, size: int) -> bytes:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o644
    info.mtime = 0
    return info.tobuf(format=tarfile.USTAR_FORMAT)


def _file_chunks(path: Path) -> Iterator[bytes]:
    with path.open("rb") as handle:
        while chunk := handle.read(_STREAM_CHUNK):
            yield chunk


@dataclass(frozen=True)
class Download:

    filename: str
    size: int
    chunks: Iterator[bytes]


def program_download(
    staging_dir: str | Path, offer: OfflineOffer, platform: str
) -> Download:
    if platform not in TOOL_PLATFORMS:
        raise FileNotFoundError(f"unknown platform {platform}")
    if _task is not None and not _task.done() and _progress["version"] == offer.version:
        raise FileNotFoundError("the offline package is being prepared")
    path = package_dir(staging_dir, offer.version) / "tools" / _tool_file(platform)
    if not path.is_file():
        raise FileNotFoundError(f"no GADNET Card Updater build for {platform}")
    ext = ".exe" if platform.startswith("windows") else ""
    return Download(
        f"gadnet-card-updater{ext}", path.stat().st_size, _file_chunks(path)
    )


def package_download(
    staging_dir: str | Path, offer: OfflineOffer, platform: str
) -> Download:
    directory = package_dir(staging_dir, offer.version)
    state = _read_state(directory)
    if state is None or state.get("state") != "ready":
        raise FileNotFoundError("the offline package is not ready")
    version = offer.version
    prefix: Path | None = None
    if platform == "package":
        filename = f"gadnet-{version}{PACKAGE_EXT}"
    elif platform in TOOL_PLATFORMS:
        prefix = directory / "tools" / _tool_file(platform)
        if not prefix.is_file():
            raise FileNotFoundError(f"no GADNET Card Updater build for {platform}")
        if platform.startswith("macos"):
            return Download(
                "gadnet-card-updater", prefix.stat().st_size, _file_chunks(prefix)
            )
        ext = ".exe" if platform.startswith("windows") else ""
        filename = f"gadnet-update-{version}-{platform}{ext}"
    else:
        raise FileNotFoundError(f"unknown platform {platform}")

    members = _members(directory, version)
    prefix_size = prefix.stat().st_size if prefix is not None else 0
    payload = _payload_size(members)

    def chunks() -> Iterator[bytes]:
        if prefix is not None:
            yield from _file_chunks(prefix)
        for name, data in members:
            size = _member_size(data)
            yield _tar_header(name, size)
            if isinstance(data, bytes):
                yield data
            else:
                yield from _file_chunks(data)
            if _padded(size) != size:
                yield b"\0" * (_padded(size) - size)
        yield b"\0" * (2 * _BLOCK)
        yield (
            prefix_size.to_bytes(8, "little")
            + payload.to_bytes(8, "little")
            + PACKAGE_MAGIC
        )

    return Download(filename, prefix_size + payload + _TRAILER_SIZE, chunks())
