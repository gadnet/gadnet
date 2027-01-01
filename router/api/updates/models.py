from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
from datetime import UTC, date, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

_logger = logging.getLogger(__name__)

SEVERITY_ORDER: dict[str, int] = {
    "negligible": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "unknown": -1,
}

VERSION_PATTERN = re.compile(r"^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.]+)?$")
MAX_VERSION_LENGTH = 64

SIG_SUFFIX = ".slhdsa.sig"


def validate_version(value: str, *, field: str = "version") -> str:
    text = (value or "").strip()
    if not text:
        raise ValueError(f"{field} must not be empty")
    if len(text) > MAX_VERSION_LENGTH:
        raise ValueError(
            f"{field} is longer than {MAX_VERSION_LENGTH} characters: {text[:32]!r}..."
        )
    if not VERSION_PATTERN.match(text):
        raise ValueError(
            f"{field} {text!r} is not a valid version "
            f"(expected {VERSION_PATTERN.pattern})"
        )
    return text


class UpdatePhase(str, Enum):

    IDLE = "idle"
    VERIFIED = "verified"
    PENDING_APPROVAL = "pending_approval"
    SCHEDULED = "scheduled"
    APPLYING_SWAP = "applying_swap"
    RESTARTING = "restarting"
    PROBING = "probing"
    AWAITING_COMMIT = "awaiting_commit"
    COMMITTED = "committed"
    ROLLING_BACK = "rolling_back"
    ROLLED_BACK = "rolled_back"
    FAILED_UNRECOVERABLE = "failed_unrecoverable"

    @property
    def is_in_flight(self) -> bool:
        return self in {
            UpdatePhase.APPLYING_SWAP,
            UpdatePhase.RESTARTING,
            UpdatePhase.PROBING,
            UpdatePhase.AWAITING_COMMIT,
            UpdatePhase.ROLLING_BACK,
        }

    @property
    def needs_admin_attention(self) -> bool:
        return self in {
            UpdatePhase.ROLLED_BACK,
            UpdatePhase.FAILED_UNRECOVERABLE,
        }


def _sha256_hex(v: str) -> str:
    value = (v or "").strip().lower()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("sha256 must be 64 hex characters")
    return value


def _relative_artifact_path(v: str) -> str:
    value = (v or "").strip()
    if not value:
        raise ValueError("artifact path must not be empty")
    if "://" in value or value.startswith("/") or value.startswith("\\"):
        raise ValueError("artifact path must be relative")
    if ".." in value.split("/"):
        raise ValueError("artifact path must not traverse upwards")
    return value


class ReleaseArtifact(BaseModel):

    model_config = ConfigDict(extra="forbid")

    path: str = Field(description="Path relative to the manifest URL's directory.")
    sha256: str = Field(description="Digest of the bundle, checked after signature.")
    size: int = Field(ge=1, description="Expected size in bytes.")

    @field_validator("sha256")
    @classmethod
    def _digest_shape(cls, v: str) -> str:
        return _sha256_hex(v)

    @field_validator("path")
    @classmethod
    def _path_must_be_relative_and_contained(cls, v: str) -> str:
        return _relative_artifact_path(v)


class ReleaseImage(ReleaseArtifact):

    bmap_path: str | None = None
    bmap_sha256: str | None = None

    @field_validator("bmap_sha256")
    @classmethod
    def _bmap_digest_shape(cls, v: str | None) -> str | None:
        return None if v is None else _sha256_hex(v)

    @field_validator("bmap_path")
    @classmethod
    def _bmap_path_shape(cls, v: str | None) -> str | None:
        return None if v is None else _relative_artifact_path(v)


class ReleaseSystem(ReleaseArtifact):

    model_config = ConfigDict(extra="ignore")

    schema_version: int
    python: str
    arch: str
    packages: list[str] = Field(
        default_factory=list,
        description=(
            "apk constraints, name>=version. One that starts with ~ applies "
            "only to a router that has the package."
        ),
    )


class Release(BaseModel):

    model_config = ConfigDict(extra="ignore")

    version: str
    released: str
    kind: Literal["security", "feature"]
    artifact: ReleaseArtifact
    min_from: str | None = None
    requirements_sha256: str | None = Field(
        default=None,
        description=(
            "SHA-256 of the release's requirements.lock - the hash-pinned file "
            "the image installs the venv from (build-lib/python-packages.sh), "
            "not requirements.txt, which names only the direct pins. The name "
            "is kept for wire compatibility. When it is absent, or differs "
            "from the installed lock and the release has no usable `system` "
            "payload, the update is refused as requires_offline_update."
        ),
    )
    reboot_required: bool = False
    image: ReleaseImage | None = Field(
        default=None,
        description=(
            "Full SD-card image for the offline update. Older routers ignore "
            "the field (extra='ignore')."
        ),
    )
    system: ReleaseSystem | None = Field(
        default=None,
        description=(
            "Libraries and packages for an update over the network. Routers "
            "from before it existed ignore the field and offer the SD card."
        ),
    )
    fixes: list[str] = Field(default_factory=list)
    summary_i18n: dict[str, str] = Field(default_factory=dict)

    def summary(self, locale: str = "en") -> str:
        return self.summary_i18n.get(locale) or self.summary_i18n.get("en") or ""

    @field_validator("version")
    @classmethod
    def _version_shape(cls, v: str) -> str:
        return validate_version(v, field="release version")

    @field_validator("min_from")
    @classmethod
    def _min_from_shape(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return validate_version(v, field="min_from")


CLIENT_APP_PLATFORMS = ("android", "windows")
CLIENT_APP_PATH_RE = re.compile(
    r"^apps/(android|windows)/([A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(apk|msi|msix|exe))$"
)
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
CLIENT_APP_SIGNATURE_SUFFIX = ".sig.json"


class ClientApp(BaseModel):

    model_config = ConfigDict(extra="ignore")

    platform: Literal["android", "windows"]
    version: str
    path: str
    sha256: str
    size: int = Field(ge=1)
    signer_fingerprint: str = Field(
        description="SHA-256 of the APK signing certificate / Authenticode leaf."
    )
    min_router_version: str | None = None
    released: str | None = None
    notes_i18n: dict[str, str] = Field(default_factory=dict)

    @field_validator("version")
    @classmethod
    def _version_shape(cls, v: str) -> str:
        return validate_version(v, field="client app version")

    @field_validator("min_router_version")
    @classmethod
    def _min_router_shape(cls, v: str | None) -> str | None:
        return None if v is None else validate_version(v, field="min_router_version")

    @field_validator("sha256", "signer_fingerprint")
    @classmethod
    def _hex_digest(cls, v: str) -> str:
        value = (v or "").strip().lower().replace(":", "")
        if not _FINGERPRINT_RE.fullmatch(value):
            raise ValueError("must be 64 hex characters")
        return value

    @model_validator(mode="after")
    def _path_matches_platform(self) -> ClientApp:
        match = CLIENT_APP_PATH_RE.fullmatch(self.path)
        if match is None or match.group(1) != self.platform:
            raise ValueError(
                f"client app path {self.path!r} is not apps/{self.platform}/<file>"
            )
        return self

    @property
    def filename(self) -> str:
        return self.path.rsplit("/", 1)[1]


DESKTOP_TOOL_PATH_RE = re.compile(
    r"^tools/card-updater/([A-Za-z0-9][A-Za-z0-9._+-]{0,63})/"
    r"gadnet-card-updater-([a-z0-9]+-[a-z0-9]+)(\.exe)?$"
)


class DesktopTool(BaseModel):

    model_config = ConfigDict(extra="ignore")

    name: Literal["card-updater"]
    version: str
    platform: Literal[
        "windows-amd64",
        "windows-arm64",
        "macos-arm64",
        "macos-amd64",
        "linux-amd64",
        "linux-arm64",
    ]
    path: str
    sha256: str
    size: int = Field(ge=1)

    @field_validator("sha256")
    @classmethod
    def _hex(cls, v: str) -> str:
        return _sha256_hex(v)

    @model_validator(mode="after")
    def _path_matches(self) -> DesktopTool:
        match = DESKTOP_TOOL_PATH_RE.fullmatch(self.path)
        if (
            match is None
            or match.group(1) != self.version
            or match.group(2) != self.platform
            or (match.group(3) is not None) != self.platform.startswith("windows")
        ):
            raise ValueError(f"tool path {self.path!r} does not match its entry")
        return self


class Manifest(BaseModel):

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    schema_version: int = Field(alias="schema")
    generated: datetime
    channel: str
    releases: list[Release] = Field(default_factory=list)
    client_apps_raw: list[Any] = Field(default_factory=list, alias="client_apps")
    tools_raw: list[Any] = Field(default_factory=list, alias="tools")

    def valid_tools(self) -> list[DesktopTool]:
        tools: list[DesktopTool] = []
        for entry in self.tools_raw:
            try:
                tools.append(DesktopTool.model_validate(entry))
            except ValidationError:
                continue
        return tools

    def valid_client_apps(self) -> list[ClientApp]:
        apps: list[ClientApp] = []
        for index, entry in enumerate(self.client_apps_raw):
            try:
                apps.append(ClientApp.model_validate(entry))
            except ValidationError as exc:
                _logger.info(
                    "manifest client_apps[%d] skipped: %s", index, exc.errors()[:1]
                )
        return apps


_CATALOG_ID = r"^[a-z0-9][a-z0-9_-]{1,63}$"
MAX_CATALOG_ENTRIES = 200
MAX_MIRROR_BYTES = 64 * 1024 * 1024
MIRROR_PATH_RE = re.compile(r"^lists/([a-z0-9][a-z0-9_-]{1,63})/([0-9a-f]{64})\.txt$")


class CatalogMirror(BaseModel):

    model_config = ConfigDict(extra="ignore")

    path: str = Field(max_length=200)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=1, le=MAX_MIRROR_BYTES)
    entries: int = Field(default=0, ge=0)
    fetched: datetime | None = None

    @field_validator("path")
    @classmethod
    def _content_addressed(cls, v: str) -> str:
        if not MIRROR_PATH_RE.fullmatch(v):
            raise ValueError("mirror path must be lists/<id>/<sha256>.txt")
        return v


class CatalogSource(BaseModel):

    model_config = ConfigDict(extra="ignore")

    id: str = Field(pattern=_CATALOG_ID)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    url: str = Field(min_length=8, max_length=2048)
    format: Literal["txt", "hosts", "rpz", "json", "adblock"] = "hosts"
    list_type: Literal["blacklist", "whitelist"] = "blacklist"
    category: Literal[
        "security", "adult", "productivity", "advertising", "custom", "other"
    ] = "other"
    entry_type: str = Field(default="domain", max_length=32)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    refresh_interval_minutes: int = Field(default=1440, ge=5, le=10080)
    recommended: bool = False
    origin: Literal["gadnet", "external"] = "external"
    provider: str = Field(default="", max_length=120)
    license: str = Field(default="", max_length=120)
    mirror: CatalogMirror | None = None

    @field_validator("url")
    @classmethod
    def _https_only(cls, v: str) -> str:
        if not v.lower().startswith("https://"):
            raise ValueError("catalogue source URLs must be https://")
        return v

    @model_validator(mode="after")
    def _mirror_matches_origin(self) -> CatalogSource:
        if self.origin == "gadnet":
            if self.mirror is None:
                raise ValueError("a gadnet catalogue source needs a mirror")
            match = MIRROR_PATH_RE.fullmatch(self.mirror.path)
            if not match or match.group(1) != self.id:
                raise ValueError("mirror path must be under lists/<this id>/")
            if match.group(2) != self.mirror.sha256:
                raise ValueError("mirror path must be named after its sha256")
            if self.format != "txt":
                raise ValueError("a mirrored list is always published as txt")
        elif self.mirror is not None:
            raise ValueError("only a gadnet catalogue source carries a mirror")
        return self


class CatalogPolicyRule(BaseModel):
    model_config = ConfigDict(extra="ignore")

    category: str = Field(min_length=1, max_length=64)
    action: Literal["block", "allow", "log_only"] = "block"


class CatalogCategorySource(BaseModel):

    model_config = ConfigDict(extra="ignore")

    category: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    provider: str = Field(default="", max_length=120)
    license: str = Field(default="", max_length=120)
    url: str = Field(min_length=9, max_length=2048, pattern=r"^https://")
    format: str = Field(default="txt", pattern=r"^[a-z0-9_]{1,32}$")
    mirror: CatalogMirror | None = None


class CatalogPolicy(BaseModel):

    model_config = ConfigDict(extra="ignore")

    id: str = Field(pattern=_CATALOG_ID)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    priority: int = Field(default=100, ge=1, le=1000)
    category_rules: list[CatalogPolicyRule] = Field(default_factory=list)
    custom_blacklist: list[str] = Field(default_factory=list, max_length=1000)
    custom_whitelist: list[str] = Field(default_factory=list, max_length=1000)
    safe_search: bool = False
    category_sources: list[CatalogCategorySource] = Field(
        default_factory=list, max_length=32
    )
    recommended: bool = False


class CatalogConditionalRule(BaseModel):

    model_config = ConfigDict(extra="ignore")

    id: str = Field(pattern=_CATALOG_ID)
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    trigger_domains: list[str] = Field(min_length=1, max_length=2000)
    blocked_domains: list[str] = Field(min_length=1, max_length=2000)
    timeout_minutes: int = Field(default=30, ge=1, le=1440)
    block_remote_desktop_ports: bool = False
    recommended: bool = False


_CATALOG_LISTS: dict[str, type[BaseModel]] = {
    "sources": CatalogSource,
    "policies": CatalogPolicy,
    "conditional_rules": CatalogConditionalRule,
}


class PolicyCatalog(BaseModel):

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    schema_version: int = Field(alias="schema")
    generated: datetime
    sequence: int = Field(default=0, ge=0)
    sources: list[CatalogSource] = Field(default_factory=list)
    policies: list[CatalogPolicy] = Field(default_factory=list)
    conditional_rules: list[CatalogConditionalRule] = Field(default_factory=list)
    skipped_entries: int = Field(default=0, ge=0)

    @model_validator(mode="before")
    @classmethod
    def _skip_unreadable_entries(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        data = dict(data)
        skipped = 0
        for key, entry_model in _CATALOG_LISTS.items():
            raw = data.get(key)
            if not isinstance(raw, list):
                continue
            if len(raw) > MAX_CATALOG_ENTRIES:
                raise ValueError(
                    f"catalogue carries more than {MAX_CATALOG_ENTRIES} entries"
                )
            kept = []
            for index, item in enumerate(raw):
                try:
                    kept.append(entry_model.model_validate(item))
                except ValidationError as exc:
                    skipped += 1
                    first = exc.errors()[0]
                    _logger.warning(
                        "policy catalogue: skipping %s[%d] (id=%s): %s at %s",
                        key,
                        index,
                        item.get("id") if isinstance(item, dict) else None,
                        first.get("msg"),
                        ".".join(str(p) for p in first.get("loc", ())),
                    )
            data[key] = kept
        data["skipped_entries"] = skipped + int(data.get("skipped_entries") or 0)
        return data

    @field_validator("sources", "policies", "conditional_rules")
    @classmethod
    def _bounded(cls, v: list) -> list:
        if len(v) > MAX_CATALOG_ENTRIES:
            raise ValueError(
                f"catalogue carries more than {MAX_CATALOG_ENTRIES} entries"
            )
        ids = [e.id for e in v]
        if len(ids) != len(set(ids)):
            raise ValueError("catalogue entry ids must be unique")
        return v


KEY_ID_PREFIX = "sha256:"

MAX_KEYSET_ENTRIES = 16

_SLH_DSA_SHA2_128S_SPKI_HEADER = bytes.fromhex("3030300b0609608648016503040314032100")
_SLH_DSA_SHA2_128S_PUBLIC_KEY_BYTES = 32
MAX_SPKI_BYTES = 1024


def _require_release_spki(der: bytes) -> None:
    header = _SLH_DSA_SHA2_128S_SPKI_HEADER
    expected_length = len(header) + _SLH_DSA_SHA2_128S_PUBLIC_KEY_BYTES
    if len(der) != expected_length or not der.startswith(header):
        raise ValueError("SPKI must contain an SLH-DSA-SHA2-128s public key")


def key_fingerprint(spki_der: bytes) -> str:
    return KEY_ID_PREFIX + hashlib.sha256(spki_der).hexdigest()


def is_release_key_usable_at(
    status: str,
    not_before: datetime | None,
    not_after: datetime | None,
    when: datetime | None,
) -> bool:
    if status in {"retired", "revoked"}:
        return False
    if when is None:
        return True
    if not_before is not None and when < not_before:
        return False
    if not_after is not None and when > not_after:
        return False
    return True


class KeyEntry(BaseModel):

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="sha256: over the DER SPKI. Self-certifying.")
    algorithm: Literal["SLH-DSA-SHA2-128s"]
    spki: str = Field(description="base64 of the DER SubjectPublicKeyInfo.")
    status: Literal["current", "next", "retired", "revoked"]
    not_before: datetime | None = None
    not_after: datetime | None = None
    supersedes: str | None = None
    revoked_at: datetime | None = None
    revocation_reason: str | None = None
    label: str = ""

    @field_validator("spki")
    @classmethod
    def _spki_is_bare_base64_der(cls, v: str) -> str:
        value = (v or "").strip()
        if not value:
            raise ValueError("spki must not be empty")
        if "-----BEGIN" in value or "-----END" in value:
            raise ValueError("spki must be base64 DER, not PEM")
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"spki is not valid base64: {exc}") from exc
        if not raw:
            raise ValueError("spki decodes to no bytes")
        if len(raw) > MAX_SPKI_BYTES:
            raise ValueError(
                f"spki decodes to {len(raw)} bytes, over the {MAX_SPKI_BYTES} cap"
            )
        _require_release_spki(raw)
        return value

    @field_validator("id")
    @classmethod
    def _id_shape(cls, v: str) -> str:
        value = (v or "").strip().lower()
        if not value.startswith(KEY_ID_PREFIX):
            raise ValueError(f"key id must start with {KEY_ID_PREFIX!r}")
        digest = value[len(KEY_ID_PREFIX) :]
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("key id must be sha256: plus 64 hex characters")
        return value

    @model_validator(mode="after")
    def _id_matches_key(self) -> KeyEntry:
        derived = key_fingerprint(base64.b64decode(self.spki, validate=True))
        if derived != self.id:
            raise ValueError(
                f"key id {self.id} does not match sha256 of its own spki ({derived})"
            )
        return self

    @property
    def spki_der(self) -> bytes:
        return base64.b64decode(self.spki, validate=True)

    def is_usable_at(self, when: datetime | None) -> bool:
        return is_release_key_usable_at(
            self.status, self.not_before, self.not_after, when
        )


class KeySet(BaseModel):

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    schema_version: int = Field(alias="schema")
    generated: datetime
    sequence: int = Field(
        ge=1,
        description=(
            "Monotonic counter owned by the publishing tool. The ONLY "
            "discriminator between a successor and the set we already hold: a "
            "timestamp comparison would depend on the publisher's clock and is "
            "ambiguous across a same-second republish."
        ),
    )
    current: str | None = None
    keys: list[KeyEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def _coherent(self) -> KeySet:
        if not self.keys:
            raise ValueError("key set must list at least one key")
        if len(self.keys) > MAX_KEYSET_ENTRIES:
            raise ValueError(
                f"key set lists {len(self.keys)} keys, over the "
                f"{MAX_KEYSET_ENTRIES} cap"
            )
        ids = [k.id for k in self.keys]
        if len(set(ids)) != len(ids):
            raise ValueError("key set lists the same key id twice")
        if self.current is not None and self.current not in ids:
            raise ValueError(f"current key {self.current} is not in the key list")
        return self

    def usable(self, when: datetime | None) -> list[KeyEntry]:
        rank = {"current": 0, "next": 1}
        return sorted(
            (k for k in self.keys if k.is_usable_at(when)),
            key=lambda k: rank.get(k.status, 9),
        )


class Vulnerability(BaseModel):

    model_config = ConfigDict(extra="ignore")

    cve: str
    severity: str = "unknown"
    fixed_in: str | None = None
    status: Literal["affected", "not_affected", "fixed", "under_investigation"] = (
        "affected"
    )
    urls: list[str] = Field(default_factory=list)
    justification: str | None = None
    review_by: str | None = None

    @field_validator("severity")
    @classmethod
    def _normalise_severity(cls, v: str) -> str:
        value = (v or "unknown").strip().lower()
        return value if value in SEVERITY_ORDER else "unknown"

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, -1)

    def waiver_expired(self, today: date | None = None) -> bool:
        if self.status != "not_affected" or not self.review_by:
            return False
        try:
            deadline = date.fromisoformat(self.review_by.strip()[:10])
        except ValueError:
            return True
        return deadline < (today or datetime.now(UTC).date())

    @property
    def is_actionable(self) -> bool:
        return self.status in {"affected", "under_investigation"} or (
            self.waiver_expired()
        )

    @property
    def is_suppressed(self) -> bool:
        return self.status == "not_affected" and not self.waiver_expired()

    @property
    def effective_status(self) -> str:
        return "waiver_expired" if self.waiver_expired() else self.status


class CveReport(BaseModel):

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    schema_version: int = Field(alias="schema")
    generated: datetime
    version: str = Field(description="The GADNET release this report describes.")
    vulnerabilities: dict[str, list[Vulnerability]] = Field(default_factory=dict)
    scanned_purls: list[str] | None = None
    scope: str | None = None

    @field_validator("version")
    @classmethod
    def _version_shape(cls, v: str) -> str:
        return validate_version(v, field="CVE report version")


class SbomComponent(BaseModel):

    model_config = ConfigDict(extra="ignore")

    purl: str
    name: str
    version: str | None = None
    type: str = "library"
    surface: str = "unknown"
    locations: list[str] = Field(default_factory=list)
    inventory_status: str = "recorded"

    @property
    def has_resolvable_version(self) -> bool:
        return bool(self.version) and "@" in self.purl


class ReleaseInventory(BaseModel):

    model_config = ConfigDict(extra="ignore")

    version: str
    generated: str | None = None
    components: list[SbomComponent] = Field(default_factory=list)

    @field_validator("version")
    @classmethod
    def _version_shape(cls, v: str) -> str:
        return validate_version(v, field="inventory version")
