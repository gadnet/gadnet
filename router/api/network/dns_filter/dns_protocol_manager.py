#!/usr/bin/env python3

import asyncio
import secrets
import ssl
import struct
import time
import uuid
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, Literal

from ...core.config import _get_system_value, get_config
from ...core.database import db
from ...core.exceptions import ValidationError
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import (
    lbu_commit_guard,
    schedule_lbu_commit_debounced,
)
from ...infrastructure.system.privileged import priv_remove_async
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from .dns_protocol_models import (
    BridgeListenerStatus,
    DNSProtocolSettings,
    DNSProtocolSettingsUpdate,
    DNSProtocolStatus,
    DNSSECMode,
    DNSSECStatus,
    ResolverHealthStatus,
    ResolverPreset,
    UpstreamProtocol,
    UpstreamResolver,
    UpstreamResolverCreate,
    UpstreamResolverUpdate,
)
from .encrypted_dns_zones import (
    ENCRYPTED_DNS_ZONE_IDS,
    DoQUnsupportedError,
    ListenerPlan,
    apply_admin_https_redirect,
    apply_encrypted_dns_firewall,
    build_listener_plan,
    is_flat_mode,
    load_zone_net_info,
    stage2_confirmed,
    unbound_supports_doq_server,
)
from .unbound_utils import (
    atomic_write,
    config_digest,
    reload_unbound,
    reload_unbound_resolver,
    resolver_conf_path,
    resolver_forward_conf_path,
    validate_unbound_config,
)

_audit_silent_logger = get_module_logger(__name__)

_DNSSEC_COUNTERS = ("secure", "bogus", "insecure")
_DNSSEC_COUNTERS_KEY = "dns:dnssec:counters"


def _enumerate_zone_listeners(
    zone_ids: list[str], plan: ListenerPlan | None = None
) -> list[BridgeListenerStatus]:
    if not zone_ids:
        return []
    plan = plan or build_listener_plan(zone_ids)
    rows: list[BridgeListenerStatus] = [
        BridgeListenerStatus(
            bridge_label=z.zone_id,
            gateway_ip=z.listen_ip,
            subnet_cidr=", ".join(z.source_cidrs),
            active=True,
        )
        for z in plan.listeners
    ]
    rows.extend(
        BridgeListenerStatus(bridge_label=zone_id, active=False, missing_key=reason)
        for zone_id, reason in plan.skipped
    )
    return rows


COOKIE_SECRET_PATH = "/etc/unbound/cookie-secret.d/cookie-secret"


def _cookie_secret_state() -> Literal["present", "missing", "unknown"]:
    try:
        Path(COOKIE_SECRET_PATH).stat()
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unknown"
    return "present"


def _get_dns_config():
    return get_config().dns


def _get_conf_dir() -> Path:
    return Path(_get_dns_config().UNBOUND_CONF_DIR)


def _get_conf_paths() -> tuple:
    conf_dir = _get_conf_dir()
    upstream = resolver_forward_conf_path()
    return (
        upstream,
        upstream.with_name("dnssec-settings.conf"),
        conf_dir / "doh-server.conf",
        conf_dir / "doq-server.conf",
        conf_dir / "server-tls.conf",
    )


def _get_fallback_conf_path():
    return resolver_forward_conf_path().with_name("forward-fallback.conf.disabled")


_DNSMASQ_DISCOVERY_PATH = Path("/etc/dnsmasq.d/encrypted-dns.conf")


def _conf_serves(conf_path: Path, directive: str) -> bool:
    try:
        return directive in conf_path.read_text()
    except OSError:
        return False


def _verify_cert_san_covers_bridges(
    cert_path: Path, bridge_ips: set[str]
) -> tuple[bool, set[str]]:
    if not bridge_ips:
        return (True, set())
    try:
        from cryptography import x509
    except ImportError:
        return (True, set())
    try:
        cert_bytes = cert_path.read_bytes()
        cert = x509.load_pem_x509_certificate(cert_bytes)
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except (FileNotFoundError, OSError, ValueError, x509.ExtensionNotFound):
        return (False, set(bridge_ips))
    cert_ips = {
        str(name.value) for name in san_ext.value if isinstance(name, x509.IPAddress)
    }
    missing = bridge_ips - cert_ips
    return (not missing, missing)


RESOLVER_PRESETS: dict[ResolverPreset, list[dict]] = {
    ResolverPreset.CLOUDFLARE: [
        {
            "name": "Cloudflare Primary",
            "address": "1.1.1.1",
            "port": 853,
            "tls_hostname": "cloudflare-dns.com",
            "priority": 10,
        },
        {
            "name": "Cloudflare Secondary",
            "address": "1.0.0.1",
            "port": 853,
            "tls_hostname": "cloudflare-dns.com",
            "priority": 11,
        },
    ],
    ResolverPreset.GOOGLE: [
        {
            "name": "Google Primary",
            "address": "8.8.8.8",
            "port": 853,
            "tls_hostname": "dns.google",
            "priority": 20,
        },
        {
            "name": "Google Secondary",
            "address": "8.8.4.4",
            "port": 853,
            "tls_hostname": "dns.google",
            "priority": 21,
        },
    ],
    ResolverPreset.QUAD9: [
        {
            "name": "Quad9 Primary",
            "address": "9.9.9.9",
            "port": 853,
            "tls_hostname": "dns.quad9.net",
            "priority": 30,
        },
        {
            "name": "Quad9 Secondary",
            "address": "149.112.112.112",
            "port": 853,
            "tls_hostname": "dns.quad9.net",
            "priority": 31,
        },
    ],
}


def _unbound_supports_doq_upstream() -> bool:
    caps_path = _get_system_value("UNBOUND_CAPS_PATH", "/etc/gadnet/unbound-caps")
    try:
        with open(caps_path, encoding="utf-8") as fh:
            for raw_line in fh:
                if raw_line.strip() == "UNBOUND_SUPPORTS_DOQ_UPSTREAM=1":
                    return True
    except OSError:
        return False
    return False


class DNSProtocolManager:

    REDIS_KEY = "dns:protocol_settings"

    def __init__(self):
        self._initialized = False
        self._apply_lock = asyncio.Lock()
        self._settings: DNSProtocolSettings | None = None

    async def initialize(self) -> bool:
        if self._initialized:
            return True

        try:
            get_module_logger(__name__).info("Initializing DNS Protocol Manager...")

            self._settings = await self._load_settings()
            self._initialized = True

            drift, drift_msg = self._detect_doh_drift(self._settings)
            if drift:
                get_module_logger(__name__).warning(drift_msg)

            await self._resync_encrypted_dns_firewall("start")
            await self._subscribe_firewall_reset()

            get_module_logger(__name__).info(
                "DNS Protocol Manager initialized successfully"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to initialize DNS Protocol Manager: {e}"
            )
            return False

    def _detect_doh_drift(self, settings: DNSProtocolSettings) -> tuple[bool, str]:
        try:
            _, _, doh_conf, _, _ = _get_conf_paths()
            on_disk = doh_conf.read_text()
        except (FileNotFoundError, OSError):
            return (False, "")
        disk_disabled = "# DoH Server disabled" in on_disk and "server:" not in on_disk
        redis_disabled = not settings.doh_server_enabled
        if disk_disabled == redis_disabled:
            return (False, "")
        return (
            True,
            "DoH drift detected — Redis state ({}) differs from on-disk "
            "config ({}). Run POST /admin/api/dns/dns-protocol/apply to "
            "reconcile.".format(
                "enabled" if not redis_disabled else "disabled",
                "disabled" if disk_disabled else "enabled",
            ),
        )

    async def _load_settings(self) -> DNSProtocolSettings:
        data = await db.get(self.REDIS_KEY)
        if data:
            try:
                return self._decode_settings(data)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Invalid protocol settings in Redis: {e}"
                )

        settings = self._default_settings()
        await self._save_settings(settings)
        return settings

    @staticmethod
    def _decode_settings(data: object) -> DNSProtocolSettings:
        settings = DNSProtocolSettings.model_validate(data)
        own = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        if own and own not in settings.domain_insecure_list:
            settings.domain_insecure_list.insert(0, own)
        return settings

    @staticmethod
    def _default_settings() -> DNSProtocolSettings:
        dns_cfg = _get_dns_config()

        default_protocol = (
            UpstreamProtocol.DOT if dns_cfg.DOT_ENABLED else UpstreamProtocol.PLAIN
        )
        default_dnssec_mode = (
            DNSSECMode.PERMISSIVE if dns_cfg.DNSSEC_PERMISSIVE else DNSSECMode.STRICT
        )
        default_insecure_domains = [
            d.strip() for d in dns_cfg.DNSSEC_INSECURE_DOMAINS.split(",") if d.strip()
        ]
        gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        if gadnet_hostname not in default_insecure_domains:
            default_insecure_domains.insert(0, gadnet_hostname)

        return DNSProtocolSettings(
            upstream_protocol=default_protocol,
            upstream_resolvers=[
                UpstreamResolver(
                    resolver_id=str(uuid.uuid4()),
                    name="Primary",
                    address=dns_cfg.DOT_PRIMARY_SERVER,
                    port=853,
                    tls_hostname=dns_cfg.DOT_PRIMARY_HOSTNAME,
                    protocol=default_protocol,
                    preset=ResolverPreset.CUSTOM,
                    priority=10,
                ),
                UpstreamResolver(
                    resolver_id=str(uuid.uuid4()),
                    name="Secondary",
                    address=dns_cfg.DOT_SECONDARY_SERVER,
                    port=853,
                    tls_hostname=dns_cfg.DOT_SECONDARY_HOSTNAME,
                    protocol=default_protocol,
                    preset=ResolverPreset.CUSTOM,
                    priority=20,
                ),
            ],
            doh_server_enabled=dns_cfg.DOH_ENABLED,
            doh_server_port=dns_cfg.DOH_SERVER_PORT,
            doh_server_endpoint=dns_cfg.DOH_SERVER_ENDPOINT,
            doq_server_enabled=dns_cfg.DOQ_ENABLED,
            doq_server_port=dns_cfg.DOQ_SERVER_PORT,
            dnssec_enabled=dns_cfg.DNSSEC_ENABLED,
            dnssec_mode=default_dnssec_mode,
            harden_dnssec_stripped=True,
            domain_insecure_list=default_insecure_domains,
        )

    async def read_settings(self) -> tuple[DNSProtocolSettings, str]:
        (saved,) = await db.mget_primary([self.REDIS_KEY])
        if saved is not None:
            return self._decode_settings(saved), "redis"
        if not await db.absence_confirmed_primary(self.REDIS_KEY):
            raise RuntimeError("DNS protocol settings absence could not be confirmed")
        return self._default_settings(), "system_conf"

    async def _save_settings(self, settings: DNSProtocolSettings) -> None:
        await db.set(self.REDIS_KEY, settings.model_dump(mode="json"))

    async def get_settings(self) -> DNSProtocolSettings:
        if not self._settings:
            self._settings = await self._load_settings()
        return self._settings

    async def update_settings(
        self, updates: DNSProtocolSettingsUpdate, updated_by: str | None = None
    ) -> DNSProtocolSettings:
        settings = await self.get_settings()
        update_data = updates.model_dump(exclude_unset=True)

        for proto in ("doh", "doq"):
            zones_key = f"{proto}_server_zones"
            flag_key = f"{proto}_server_enabled"
            zones = update_data.pop(zones_key, None)
            flag = update_data.pop(flag_key, None)
            if zones is None and flag is None:
                continue
            if zones is None:
                zones = list(ENCRYPTED_DNS_ZONE_IDS) if flag else []
            if proto == "doq" and zones and not unbound_supports_doq_server():
                raise DoQUnsupportedError(
                    "DNS-over-QUIC cannot be enabled: the installed Unbound was "
                    "built without QUIC support (stock Alpine package). Install "
                    "an image built with the custom DoQ resolver first."
                )
            setattr(settings, zones_key, zones)
            setattr(settings, flag_key, bool(zones))
            update_data[zones_key] = zones

        for key, value in update_data.items():
            if key in ("doh_server_zones", "doq_server_zones"):
                continue
            setattr(settings, key, value)

        settings.updated_at = datetime.now(UTC)
        settings.updated_by = updated_by

        await self._save_settings(settings)
        self._settings = settings

        get_module_logger(__name__).info(
            f"DNS protocol settings updated: {list(update_data.keys())}"
        )
        return settings

    async def list_resolvers(self) -> list[UpstreamResolver]:
        settings = await self.get_settings()
        return sorted(settings.upstream_resolvers, key=lambda r: r.priority)

    async def add_resolver(self, request: UpstreamResolverCreate) -> UpstreamResolver:
        settings = await self.get_settings()

        resolver = UpstreamResolver(
            resolver_id=str(uuid.uuid4()),
            name=request.name,
            address=request.address,
            port=request.port,
            tls_hostname=request.tls_hostname,
            protocol=request.protocol,
            preset=ResolverPreset.CUSTOM,
            enabled=request.enabled,
            priority=request.priority,
        )

        settings.upstream_resolvers.append(resolver)
        settings.updated_at = datetime.now(UTC)
        await self._save_settings(settings)
        self._settings = settings

        get_module_logger(__name__).info(
            f"Added upstream resolver: {resolver.name} ({resolver.address})"
        )
        return resolver

    async def update_resolver(
        self, resolver_id: str, updates: UpstreamResolverUpdate
    ) -> UpstreamResolver | None:
        settings = await self.get_settings()
        resolver_index = None
        existing = None
        for idx, r in enumerate(settings.upstream_resolvers):
            if r.resolver_id == resolver_id:
                existing = r
                resolver_index = idx
                break

        if existing is None or resolver_index is None:
            return None

        merged = existing.model_dump()
        merged.update(updates.model_dump(exclude_unset=True))
        resolver = UpstreamResolver(**merged)
        settings.upstream_resolvers[resolver_index] = resolver

        settings.updated_at = datetime.now(UTC)
        await self._save_settings(settings)
        self._settings = settings

        get_module_logger(__name__).info(f"Updated resolver: {resolver.name}")
        return resolver

    async def delete_resolver(self, resolver_id: str) -> bool:
        settings = await self.get_settings()
        original_count = len(settings.upstream_resolvers)
        settings.upstream_resolvers = [
            r for r in settings.upstream_resolvers if r.resolver_id != resolver_id
        ]

        if len(settings.upstream_resolvers) == original_count:
            return False

        settings.updated_at = datetime.now(UTC)
        await self._save_settings(settings)
        self._settings = settings

        get_module_logger(__name__).info(f"Deleted resolver: {resolver_id}")
        return True

    async def reorder_resolvers(
        self, resolver_ids: list[str]
    ) -> list[UpstreamResolver]:
        settings = await self.get_settings()

        resolver_map = {r.resolver_id: r for r in settings.upstream_resolvers}

        for idx, rid in enumerate(resolver_ids):
            if rid in resolver_map:
                resolver_map[rid].priority = (idx + 1) * 10

        settings.updated_at = datetime.now(UTC)
        await self._save_settings(settings)
        self._settings = settings

        return sorted(settings.upstream_resolvers, key=lambda r: r.priority)

    async def add_from_preset(self, preset: ResolverPreset) -> list[UpstreamResolver]:
        if preset not in RESOLVER_PRESETS:
            return []

        settings = await self.get_settings()
        added = []

        for resolver_def in RESOLVER_PRESETS[preset]:
            exists = any(
                r.address == resolver_def["address"]
                for r in settings.upstream_resolvers
            )
            if exists:
                continue

            resolver = UpstreamResolver(
                resolver_id=str(uuid.uuid4()),
                name=resolver_def["name"],
                address=resolver_def["address"],
                port=resolver_def["port"],
                tls_hostname=resolver_def["tls_hostname"],
                protocol=UpstreamProtocol.DOT,
                preset=preset,
                priority=resolver_def["priority"],
            )
            settings.upstream_resolvers.append(resolver)
            added.append(resolver)

        if added:
            settings.updated_at = datetime.now(UTC)
            await self._save_settings(settings)
            self._settings = settings

            get_module_logger(__name__).info(
                f"Added {len(added)} resolvers from preset: {preset.value}"
            )

        return added

    def get_presets(self) -> dict[str, list[dict]]:
        result = {}
        for preset, resolvers in RESOLVER_PRESETS.items():
            result[preset.value] = resolvers
        return result

    async def list_insecure_domains(self) -> list[str]:
        settings = await self.get_settings()
        return settings.domain_insecure_list

    async def add_insecure_domain(self, domain: str) -> list[str]:
        settings = await self.get_settings()
        domain = domain.strip().lower().strip(".")

        if domain not in settings.domain_insecure_list:
            settings.domain_insecure_list.append(domain)
            settings.updated_at = datetime.now(UTC)
            await self._save_settings(settings)
            self._settings = settings

            get_module_logger(__name__).info(f"Added DNSSEC insecure domain: {domain}")
            await self._emit_audit(
                "dnssec_insecure_domain_added",
                "high",
                {"domain": domain, "list_size": len(settings.domain_insecure_list)},
            )

        return settings.domain_insecure_list

    async def remove_insecure_domain(self, domain: str) -> bool:
        settings = await self.get_settings()
        domain = domain.strip().lower().strip(".")

        if domain not in settings.domain_insecure_list:
            return False

        gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        if domain == gadnet_hostname:
            get_module_logger(__name__).warning(
                f"Cannot remove {gadnet_hostname} from DNSSEC insecure list"
            )
            return False

        settings.domain_insecure_list.remove(domain)
        settings.updated_at = datetime.now(UTC)
        await self._save_settings(settings)
        self._settings = settings

        get_module_logger(__name__).info(f"Removed DNSSEC insecure domain: {domain}")
        await self._emit_audit(
            "dnssec_insecure_domain_removed",
            "medium",
            {"domain": domain, "list_size": len(settings.domain_insecure_list)},
        )
        return True

    def generate_forward_zone_config(self, settings: DNSProtocolSettings) -> str:
        proto = settings.upstream_protocol

        if proto in (UpstreamProtocol.DOT, UpstreamProtocol.DOQ) and any(
            r.enabled and not r.tls_hostname for r in settings.upstream_resolvers
        ):
            raise ValidationError("DoT/DoQ requires a TLS authentication hostname")

        if proto == UpstreamProtocol.DOQ and not _unbound_supports_doq_upstream():
            raise ValidationError(
                "DoQ upstream selected, but the installed unbound build does "
                "not recognize `forward-quic-upstream` (RFC 9250 client). "
                "Track NLnet Labs unbound issue #1125; until a build with the "
                "directive is deployed, switch upstream_protocol back to DOT "
                "or PLAIN. The capability marker lives at "
                "/etc/gadnet/unbound-caps (override via UNBOUND_CAPS_PATH)."
            )

        lines = ["# Generated by GADNET DNS Protocol Manager"]

        if proto in (UpstreamProtocol.DOT, UpstreamProtocol.DOQ):
            ca_bundle = _get_system_value(
                "TLS_CA_BUNDLE_PATH", "/etc/ssl/certs/ca-certificates.crt"
            )
            lines.append("server:")
            lines.append(f'    tls-cert-bundle: "{ca_bundle}"')
            lines.append("")

        lines.append("forward-zone:")
        lines.append('    name: "."')

        if proto == UpstreamProtocol.DOT:
            lines.append("    forward-tls-upstream: yes")
        elif proto == UpstreamProtocol.DOQ:
            lines.append("    forward-tls-upstream: no")
            lines.append("    forward-quic-upstream: yes")
        else:
            lines.append("    forward-tls-upstream: no")

        resolvers = sorted(
            [r for r in settings.upstream_resolvers if r.enabled],
            key=lambda r: r.priority,
        )

        for resolver in resolvers:
            if proto in (UpstreamProtocol.DOT, UpstreamProtocol.DOQ):
                hostname = resolver.tls_hostname or ""
                if hostname:
                    lines.append(
                        f"    forward-addr: {resolver.address}@{resolver.port}#{hostname}"
                    )
                else:
                    lines.append(
                        f"    forward-addr: {resolver.address}@{resolver.port}"
                    )
            else:
                lines.append(f"    forward-addr: {resolver.address}")

        lines.append("")
        return "\n".join(lines)

    def generate_plain_fallback_forward_config(
        self, settings: DNSProtocolSettings
    ) -> str:
        if (
            settings.upstream_protocol != UpstreamProtocol.DOT
            or not settings.allow_plain_fallback
        ):
            return ""

        lines = [
            "# Generated by GADNET DNS Protocol Manager (fallback block).",
            "# Activated by gadnet-dns-watchdog when DoT (TCP/853) fails to",
            "# every configured upstream. Never loaded simultaneously with",
            "# the primary DoT forward-zone — watchdog toggles file suffix.",
            "forward-zone:",
            '    name: "."',
            "    forward-tls-upstream: no",
            "    forward-first: no",
        ]

        resolvers = sorted(
            [r for r in settings.upstream_resolvers if r.enabled],
            key=lambda r: r.priority,
        )
        for resolver in resolvers:
            lines.append(f"    forward-addr: {resolver.address}")

        lines.append("")
        return "\n".join(lines)

    def generate_dnssec_config(self, settings: DNSProtocolSettings) -> str:
        lines = ["# Generated by GADNET DNS Protocol Manager"]
        lines.append("server:")

        if settings.dnssec_enabled:
            if settings.dnssec_mode == DNSSECMode.STRICT:
                lines.append("    val-permissive-mode: no")
            else:
                lines.append("    val-permissive-mode: yes")
        else:
            lines.append("    val-permissive-mode: yes")

        lines.append("    harden-dnssec-stripped: yes")

        lines.append("    harden-glue: yes")
        lines.append("    harden-below-nxdomain: yes")
        lines.append("    harden-referral-path: yes")

        lines.append("    qname-minimisation: yes")
        lines.append("    qname-minimisation-strict: no")

        for cidr in (
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "fc00::/7",
            "fe80::/10",
            "::1/128",
        ):
            lines.append(f"    private-address: {cidr}")

        for domain in settings.domain_insecure_list:
            lines.append(f'    domain-insecure: "{domain}"')

        lines.append('    private-domain: "home.arpa."')

        gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        if gadnet_hostname in settings.domain_insecure_list:
            lines.append(f'    private-domain: "{gadnet_hostname}"')
        else:
            lines.append(f'    private-domain: "{gadnet_hostname}"')

        lines.append("")
        return "\n".join(lines)

    @staticmethod
    def _ddr_directives(
        settings: DNSProtocolSettings,
        doh_plan: ListenerPlan | None,
        doq_plan: ListenerPlan | None,
    ) -> list[str]:
        if not settings.doh_discovery_enabled:
            return []
        all_zones = set(ENCRYPTED_DNS_ZONE_IDS)
        doh_everywhere = doh_plan is not None and set(doh_plan.zone_ids) == all_zones
        doq_everywhere = (
            doq_plan is not None
            and set(doq_plan.zone_ids) == all_zones
            and unbound_supports_doq_server()
        )
        from .encrypted_dns_discovery import build_ddr_local_data

        return build_ddr_local_data(
            _get_system_value("GADNET_HOSTNAME", "gadnet.lan"),
            doh_port=settings.doh_server_port if doh_everywhere else None,
            dohpath=settings.doh_server_endpoint,
            doq_port=settings.doq_server_port if doq_everywhere else None,
        )

    @staticmethod
    def _emit_zone_listeners(lines: list[str], plan: ListenerPlan, port: int) -> None:
        mode = (
            "flat mode: ROUTER_IP, gated by source range"
            if plan.flat_mode
            else "VLAN mode: enabled zones' gateways"
        )
        zones = ", ".join(plan.zone_ids) or "none placeable"
        lines.append(f"    # Per-zone listener ({mode}); zones: {zones}")
        for zone_id, reason in plan.skipped:
            lines.append(f"    # skipped {zone_id}: {reason}")
        for ip in plan.listen_ips:
            lines.append(f"    interface: {ip}@{port}")
        for cidr in plan.source_cidrs:
            lines.append(f"    access-control: {cidr} allow")

    @staticmethod
    def _unplaced_stub(label: str, plan: ListenerPlan) -> str:
        reasons = "; ".join(f"{z}: {r}" for z, r in plan.skipped)
        return (
            f"# {label} Server disabled - no enabled zone could be placed: {reasons}\n"
        )

    def generate_doh_server_config(
        self,
        settings: DNSProtocolSettings,
        plan: ListenerPlan | None = None,
        doq_plan: ListenerPlan | None = None,
    ) -> str:
        if not settings.doh_server_zones:
            return "# DoH Server disabled\n"
        plan = plan or build_listener_plan(settings.doh_server_zones)
        if not plan.listeners:
            return self._unplaced_stub("DoH", plan)

        lines = ["# Generated by GADNET DNS Protocol Manager"]
        lines.append("# DoH Server - serves DNS-over-HTTPS to the enabled zones")
        lines.append("# RFC-C-02: per-zone interface binding (no 0.0.0.0/::0 wildcard)")
        lines.append(
            "# Unbound is h2-only here. HTTP/2 is recommended by RFC 8484 §5.2."
        )
        lines.append("server:")

        port = settings.doh_server_port
        self._emit_zone_listeners(lines, plan, port)

        lines.append(f"    https-port: {port}")
        lines.append(f'    http-endpoint: "{settings.doh_server_endpoint}"')
        dns_cfg = _get_dns_config()
        lines.append(f'    tls-service-key: "{dns_cfg.UNBOUND_TLS_KEY_PATH}"')
        lines.append(f'    tls-service-pem: "{dns_cfg.UNBOUND_TLS_CERT_PATH}"')
        if settings.doh_response_padding_enabled:
            lines.append("    pad-responses: yes")
        if doq_plan is None and settings.doq_server_zones:
            doq_plan = build_listener_plan(settings.doq_server_zones)
        for directive in self._ddr_directives(settings, plan, doq_plan):
            lines.append(f"    {directive}")
        lines.append("")
        return "\n".join(lines)

    def generate_doq_server_config(
        self,
        settings: DNSProtocolSettings,
        plan: ListenerPlan | None = None,
        doh_plan: ListenerPlan | None = None,
    ) -> str:
        if not settings.doq_server_zones:
            return "# DoQ Server disabled\n"
        if not unbound_supports_doq_server():
            return (
                "# DoQ Server disabled - the installed Unbound has no "
                "DNS-over-QUIC support (UNBOUND_SUPPORTS_DOQ_SERVER != 1)\n"
            )
        plan = plan or build_listener_plan(settings.doq_server_zones)
        if not plan.listeners:
            return self._unplaced_stub("DoQ", plan)

        lines = ["# Generated by GADNET DNS Protocol Manager"]
        lines.append(
            "# DoQ Server - serves DNS-over-QUIC (RFC 9250) to the enabled zones"
        )
        lines.append("# Requires custom-built Unbound (--enable-dnsoverquic)")
        lines.append("server:")

        port = settings.doq_server_port
        self._emit_zone_listeners(lines, plan, port)

        lines.append(f"    quic-port: {port}")
        lines.append("    quic-size: 8m")
        dns_cfg = _get_dns_config()
        lines.append(f'    tls-service-key: "{dns_cfg.UNBOUND_TLS_KEY_PATH}"')
        lines.append(f'    tls-service-pem: "{dns_cfg.UNBOUND_TLS_CERT_PATH}"')
        if doh_plan is None and settings.doh_server_zones:
            doh_plan = build_listener_plan(settings.doh_server_zones)
        if doh_plan is None or not doh_plan.listeners:
            for directive in self._ddr_directives(settings, None, plan):
                lines.append(f"    {directive}")
        lines.append("")
        return "\n".join(lines)

    def generate_unbound_server_overrides(self, settings: DNSProtocolSettings) -> str:
        idle_seconds = settings.dot_tls_idle_timeout_sec
        idle_ms = int(idle_seconds) * 1000
        lines = [
            "# Generated by GADNET DNS Protocol Manager",
            "# server: overrides for operator-tunable TLS knobs (DOT-MED-01)",
            "# Source: DNSProtocolSettings.dot_tls_idle_timeout_sec (admin UI)",
            "server:",
            f"    # RFC 7828 EDNS0 TCP-keepalive; operator value {idle_seconds}s",
            "    edns-tcp-keepalive: yes",
            f"    edns-tcp-keepalive-timeout: {idle_ms}",
            f"    tcp-idle-timeout: {idle_ms}",
        ]
        lines.extend(self._front_cookie_directives())
        lines.extend(self._front_validation_directives(settings))
        lines.append("")
        return "\n".join(lines)

    def _front_cookie_directives(self) -> list[str]:
        lines = [
            "    # RFC 7873 DNS Cookies for LAN clients (RFC-DNS-02)",
            "    answer-cookie: yes",
        ]
        state = _cookie_secret_state()
        if state == "present":
            lines.append(f'    cookie-secret-file: "{COOKIE_SECRET_PATH}"')
        elif state == "missing":
            self._schedule_audit(
                "dns_unbound_cookie_secret_missing",
                "low",
                {"expected_path": COOKIE_SECRET_PATH},
            )
        return lines

    @staticmethod
    def _front_validation_directives(settings: DNSProtocolSettings) -> list[str]:
        strict = settings.dnssec_enabled and settings.dnssec_mode == DNSSECMode.STRICT
        if not settings.dnssec_enabled and not _get_system_value(
            "DNS_FRONT_DNSSEC_VALIDATION", False, bool
        ):
            return ['    module-config: "respip iterator"']
        anchor = _get_dns_config().UNBOUND_TRUST_ANCHOR_PATH
        lines = [
            "    # RFC 4035: CD answers must not bypass validation on cache hits.",
            '    module-config: "respip validator iterator"',
            f'    trust-anchor-file: "{anchor}"',
            f"    val-permissive-mode: {'no' if strict else 'yes'}",
        ]
        insecure = [
            _get_system_value("GADNET_HOSTNAME", "gadnet.lan"),
            _get_system_value("LEGACY_HOSTNAME", "gadnet"),
        ]
        insecure.extend(settings.domain_insecure_list)
        for domain in dict.fromkeys(d for d in insecure if d):
            lines.append(f'    domain-insecure: "{domain}"')
        return lines

    def _schedule_audit(
        self, event_type: str, severity: str, details: dict[str, Any]
    ) -> None:
        try:
            asyncio.get_running_loop()
        except RuntimeError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
            return
        asyncio.create_task(self._emit_audit(event_type, severity, details))

    async def apply_configuration(self) -> tuple[bool, str]:
        task = asyncio.create_task(self._apply_configuration_serially())
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await asyncio.shield(task)
            raise

    async def _apply_configuration_serially(self) -> tuple[bool, str]:
        async with self._apply_lock:
            return await self._apply_configuration()

    async def _apply_configuration(self) -> tuple[bool, str]:
        settings = await self.get_settings()

        valid, message = await self._validate_apply_settings(settings)
        if not valid:
            return False, message
        await self._warn_apply_port_desync(settings)

        forward_path, dnssec_path, doh_path, doq_path, server_tls_path = (
            _get_conf_paths()
        )
        try:
            prev_doq_enabled: bool | None = "quic-port" in await asyncio.to_thread(
                doq_path.read_text
            )
        except (OSError, ValueError):
            prev_doq_enabled = None

        forward_config = self.generate_forward_zone_config(settings)
        dnssec_config = self.generate_dnssec_config(settings)
        zone_info = await load_zone_net_info()
        flat_mode = is_flat_mode()
        doh_plan = build_listener_plan(
            settings.doh_server_zones, zone_info=zone_info, flat_mode=flat_mode
        )
        doq_plan = build_listener_plan(
            settings.doq_server_zones, zone_info=zone_info, flat_mode=flat_mode
        )
        doh_config = self.generate_doh_server_config(
            settings, plan=doh_plan, doq_plan=doq_plan
        )
        doq_config = self.generate_doq_server_config(
            settings, plan=doq_plan, doh_plan=doh_plan
        )
        server_tls_config = self.generate_unbound_server_overrides(settings)
        fallback_config = self.generate_plain_fallback_forward_config(settings)

        files = {
            forward_path: forward_config,
            dnssec_path: dnssec_config,
            doh_path: doh_config,
            doq_path: doq_config,
            server_tls_path: server_tls_config,
            _get_fallback_conf_path(): fallback_config or None,
        }
        applied, message = await self._apply_unbound_files(files, doh_plan)
        if not applied:
            return False, message

        return await self._finish_applied_configuration(
            settings, doh_plan, doq_plan, prev_doq_enabled, "quic-port" in doq_config
        )

    async def _finish_applied_configuration(
        self,
        settings: DNSProtocolSettings,
        doh_plan: ListenerPlan,
        doq_plan: ListenerPlan,
        prev_doq_enabled: bool | None,
        doq_live: bool,
    ) -> tuple[bool, str]:
        logger = get_module_logger(__name__)
        try:
            fw_ok, fw_msg = await apply_encrypted_dns_firewall(
                doh_zones=doh_plan.zone_ids,
                doh_port=settings.doh_server_port,
                doq_zones=doq_plan.zone_ids if doq_live else [],
                doq_port=settings.doq_server_port,
            )
            if not fw_ok:
                logger.warning(f"Encrypted-DNS firewall sync failed: {fw_msg}")
                await self._emit_audit(
                    "dns_encrypted_listener_firewall_failed", "high", {"detail": fw_msg}
                )

            try:
                await self._write_discovery_snippet(
                    settings, doh_plan, doq_plan if doq_live else None
                )
            except Exception as discovery_err:
                logger.warning(
                    f"Encrypted-DNS discovery snippet write/reload failed: {discovery_err}"
                )

            await self._audit_applied_configuration(
                settings,
                doh_plan,
                doq_plan,
                prev_doq_enabled,
                doq_live,
            )
            return (True, "Configuration applied successfully")

        except Exception:
            logger.exception("Could not finish encrypted DNS firewall or audit updates")
            return True, "Configuration applied successfully with follow-up errors"

    async def _validate_apply_settings(
        self, settings: DNSProtocolSettings
    ) -> tuple[bool, str]:
        enabled_resolvers = [r for r in settings.upstream_resolvers if r.enabled]
        if not enabled_resolvers:
            return (False, "At least one enabled upstream resolver is required")

        if settings.upstream_protocol in (UpstreamProtocol.DOT, UpstreamProtocol.DOQ):
            for r in enabled_resolvers:
                if not r.tls_hostname:
                    return (
                        False,
                        f"Resolver {r.name} requires TLS hostname for DoT/DoQ protocol",
                    )

        if (
            settings.dnssec_mode == DNSSECMode.STRICT
            and settings.allow_plain_fallback
            and settings.upstream_protocol == UpstreamProtocol.DOT
        ):
            get_module_logger(__name__).warning(
                "RFC-C-03: rejecting DNS apply — dnssec_mode=STRICT with "
                "allow_plain_fallback=True under DoT silently downgrades "
                "the privacy guarantee. Set dnssec_mode=PERMISSIVE or "
                "allow_plain_fallback=False."
            )
            await self._emit_audit(
                "dns_apply_rejected_strict_fallback_conflict",
                "high",
                {
                    "dnssec_mode": settings.dnssec_mode.value,
                    "allow_plain_fallback": settings.allow_plain_fallback,
                    "upstream_protocol": settings.upstream_protocol.value,
                },
            )
            return (
                False,
                "Inconsistent settings (RFC-C-03): dnssec_mode=STRICT "
                "cannot coexist with allow_plain_fallback=True under DoT. "
                "Choose PERMISSIVE DNSSEC or disable plain-DNS fallback.",
            )
        return True, ""

    async def _warn_apply_port_desync(self, settings: DNSProtocolSettings) -> None:
        env_doh_port = _get_system_value("DOH_SERVER_PORT", 443, int)
        env_doq_port = _get_system_value("DOQ_SERVER_PORT", 853, int)
        if (
            settings.doh_server_port != env_doh_port
            or settings.doq_server_port != env_doq_port
        ):
            get_module_logger(__name__).warning(
                "DNS port desync — Pydantic vs system.conf differ. "
                f"DoH: pydantic={settings.doh_server_port} env={env_doh_port}; "
                f"DoQ: pydantic={settings.doq_server_port} env={env_doq_port}. "
                "iptables-base reads env at boot; mismatch may produce "
                "silent firewall drops. Save settings from /admin/dns-filter "
                "or reboot to re-read system.conf."
            )
            await self._emit_audit(
                "dns_port_desync_warning",
                "low",
                {
                    "pydantic_doh_port": settings.doh_server_port,
                    "env_doh_port": env_doh_port,
                    "pydantic_doq_port": settings.doq_server_port,
                    "env_doq_port": env_doq_port,
                },
            )

    async def _audit_applied_configuration(
        self,
        settings: DNSProtocolSettings,
        doh_plan: ListenerPlan,
        doq_plan: ListenerPlan,
        prev_doq_enabled: bool | None,
        doq_live: bool,
    ) -> None:
        get_module_logger(__name__).info(
            "DNS protocol configuration applied successfully"
        )
        await self._emit_audit(
            "dns_apply_succeeded",
            "medium",
            {
                "protocol": settings.upstream_protocol.value,
                "dnssec_mode": settings.dnssec_mode.value,
                "doh_server_enabled": settings.doh_server_enabled,
                "doh_server_zones": ",".join(doh_plan.zone_ids),
                "doh_server_port": settings.doh_server_port,
                "doh_server_endpoint": settings.doh_server_endpoint,
                "doh_discovery_enabled": settings.doh_discovery_enabled,
                "doq_server_enabled": settings.doq_server_enabled,
                "doq_server_zones": ",".join(doq_plan.zone_ids),
                "doq_server_port": settings.doq_server_port,
                "resolver_count": len(settings.upstream_resolvers),
            },
        )

        if prev_doq_enabled is not None:
            if doq_live and not prev_doq_enabled:
                await self._emit_audit(
                    "dns_doq_listener_started",
                    "medium",
                    {"port": settings.doq_server_port},
                )
            elif not doq_live and prev_doq_enabled:
                await self._emit_audit(
                    "dns_doq_listener_stopped",
                    "medium",
                    {},
                )

    async def _apply_unbound_files(
        self, files: dict[Path, str | None], doh_plan: ListenerPlan
    ) -> tuple[bool, str]:
        async with lbu_commit_guard():
            previous: dict[Path, str | None] = {}
            reload_attempted = False
            try:
                for path, content in files.items():
                    try:
                        original = await asyncio.to_thread(path.read_text)
                    except FileNotFoundError:
                        original = None
                    if original == content or (
                        original is not None
                        and content is not None
                        and config_digest(original) == config_digest(content)
                    ):
                        continue
                    previous[path] = original
                    await self._set_unbound_file(path, content)

                valid, message = await self._check_config()
                if valid:
                    valid, message = await self._check_doh_certificate(doh_plan)
                else:
                    message = f"Configuration validation failed: {message}"
                if valid:
                    reload_attempted = True
                    if await reload_unbound_resolver() and await reload_unbound():
                        if previous:
                            schedule_lbu_commit_debounced("DNS protocol configuration")
                        return True, ""
                    message = "Failed to reload Unbound after config change"
                    await self._emit_audit("dns_apply_reload_failed", "high", {})
            except Exception as exc:
                get_module_logger(__name__).exception(
                    "Failed to apply DNS configuration"
                )
                message = f"Failed to apply configuration: {exc}"
                await self._emit_audit(
                    "dns_apply_failed", "high", {"error_class": type(exc).__name__}
                )

            if not await self._restore_unbound_files(previous, reload_attempted):
                message += ". Unbound recovery failed, check router logs"
            return False, message

    @staticmethod
    async def _set_unbound_file(path: Path, content: str | None) -> None:
        if content is None:
            await priv_remove_async(path, force=True)
        else:
            await atomic_write(path, content, commit=False, skip_if_unchanged=False)

    async def _check_doh_certificate(self, doh_plan: ListenerPlan) -> tuple[bool, str]:
        if doh_plan.listeners:
            bridge_ips = set(doh_plan.listen_ips)
            dns_cfg = _get_dns_config()
            cert_path = Path(dns_cfg.UNBOUND_TLS_CERT_PATH)
            san_ok, missing_ips = _verify_cert_san_covers_bridges(cert_path, bridge_ips)
            if not san_ok:
                await self._emit_audit(
                    "dns_apply_failed",
                    "high",
                    {
                        "error_class": "DohSanMismatch",
                        "missing_ips": sorted(missing_ips),
                        "cert_path": str(cert_path),
                    },
                )
                return (
                    False,
                    "DoH cert SAN does not cover bridge gateway IPs: "
                    f"{sorted(missing_ips)}. Reissue the listener cert "
                    "with the missing SANs before retrying.",
                )
        return True, ""

    async def _write_discovery_snippet(
        self,
        settings: DNSProtocolSettings,
        doh_plan: ListenerPlan,
        doq_plan: ListenerPlan | None,
    ) -> None:
        from .encrypted_dns_discovery import (
            ZoneDiscovery,
            render_dnsmasq_encrypted_dns_snippet,
            write_dnsmasq_encrypted_dns_snippet,
        )

        zones: list[ZoneDiscovery] = []
        if settings.doh_discovery_enabled and await stage2_confirmed():
            by_zone: dict[str, ZoneDiscovery] = {}
            for proto, plan in (("doh", doh_plan), ("doq", doq_plan)):
                if plan is None:
                    continue
                for z in plan.listeners:
                    prev = by_zone.get(z.zone_id) or ZoneDiscovery(
                        zone_id=z.zone_id, resolver_ip=z.listen_ip
                    )
                    by_zone[z.zone_id] = ZoneDiscovery(
                        zone_id=prev.zone_id,
                        resolver_ip=prev.resolver_ip,
                        doh=prev.doh or proto == "doh",
                        doq=prev.doq or proto == "doq",
                    )
            zones = [by_zone[z] for z in ENCRYPTED_DNS_ZONE_IDS if z in by_zone]
        content = render_dnsmasq_encrypted_dns_snippet(
            zones,
            adn=_get_system_value("GADNET_HOSTNAME", "gadnet.lan"),
            doh_port=settings.doh_server_port,
            dohpath=settings.doh_server_endpoint,
            doq_port=settings.doq_server_port,
        )
        if write_dnsmasq_encrypted_dns_snippet(_DNSMASQ_DISCOVERY_PATH, content):
            await run_command_with_timeout(
                ["doas", "/sbin/rc-service", "dnsmasq", "reload"],
                timeout=10.0,
            )

    async def _resync_encrypted_dns_firewall(self, reason: str) -> None:
        settings = self._settings
        if settings is None:
            return
        if not (settings.doh_server_zones or settings.doq_server_zones):
            try:
                ok, msg = await apply_admin_https_redirect(
                    doh_zones=[], doh_port=settings.doh_server_port
                )
                if not ok:
                    get_module_logger(__name__).warning(
                        f"Admin HTTPS redirect sync failed ({reason}): {msg}"
                    )
            except Exception as exc:
                get_module_logger(__name__).warning(
                    f"Admin HTTPS redirect sync failed ({reason}): {exc}"
                )
            return
        try:
            fw_ok, fw_msg = await self.sync_encrypted_dns_firewall()
            if not fw_ok:
                get_module_logger(__name__).warning(
                    f"Encrypted-DNS firewall sync failed ({reason}): {fw_msg}"
                )
        except Exception as fw_err:
            get_module_logger(__name__).warning(
                f"Encrypted-DNS firewall sync failed ({reason}): {fw_err}"
            )

    async def _subscribe_firewall_reset(self) -> None:
        if getattr(self, "_fw_reset_subscribed", False):
            return
        try:
            from ...infrastructure.system.system_events import get_event_bus

            async def _on_reset(_event: Any) -> None:
                await self._resync_encrypted_dns_firewall("firewall.base.reset")

            await get_event_bus().subscribe("firewall.base.reset", _on_reset)
            self._fw_reset_subscribed = True
        except Exception as exc:
            get_module_logger(__name__).debug(
                f"firewall reset subscribe skipped for encrypted DNS: {exc}"
            )

    async def sync_encrypted_dns_firewall(self) -> tuple[bool, str]:
        settings = await self.get_settings()
        doq_zones = settings.doq_server_zones if unbound_supports_doq_server() else []
        return await apply_encrypted_dns_firewall(
            doh_zones=settings.doh_server_zones,
            doh_port=settings.doh_server_port,
            doq_zones=doq_zones,
            doq_port=settings.doq_server_port,
        )

    @staticmethod
    async def _emit_audit(
        event_type: str, severity: str, details: dict[str, Any]
    ) -> None:
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=event_type,
                username="system",
                details=details,
                severity=severity,
            )
        except Exception as audit_err:
            _audit_silent_logger.warning(
                "DNS audit emission failed (%s): %s", event_type, audit_err
            )

    async def _check_config(self) -> tuple[bool, str]:
        try:
            from ...infrastructure.system.privileged import priv_command_argv

            returncode, stdout, stderr = await run_command_with_timeout(
                priv_command_argv("unbound-checkconf"), timeout=20.0
            )
            if returncode == 0:
                return await validate_unbound_config(resolver_conf_path())
            if stderr:
                error_msg = stderr.decode()
            elif stdout:
                error_msg = stdout.decode()
            else:
                error_msg = "Unknown error"
            return (False, error_msg)
        except Exception as e:
            return (False, str(e))

    async def _restore_unbound_files(
        self, previous: dict[Path, str | None], reload_attempted: bool
    ) -> bool:
        logger = get_module_logger(__name__)
        restored = True
        for path, content in reversed(previous.items()):
            try:
                await self._set_unbound_file(path, content)
            except Exception:
                restored = False
                logger.exception("Failed to restore Unbound file %s", path)

        if restored and reload_attempted:
            for reload_service in (
                reload_unbound_resolver,
                partial(reload_unbound, force=True),
            ):
                try:
                    restored = await reload_service() and restored
                except Exception:
                    restored = False
                    logger.exception(
                        "Failed to reload Unbound after restoring configuration"
                    )
        return restored

    @staticmethod
    def _build_dns_a_query(qname: str) -> bytes:
        txid = secrets.randbits(16)
        header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        qname_wire = b""
        for label in qname.strip(".").split("."):
            if not label:
                continue
            label_bytes = label.encode("ascii")
            if len(label_bytes) > 63:
                raise ValueError("Label exceeds RFC 1035 §3.1 63-byte cap")
            qname_wire += bytes([len(label_bytes)]) + label_bytes
        qname_wire += b"\x00"
        return header + qname_wire + struct.pack(">HH", 1, 1)

    @staticmethod
    async def _probe_dot_resolves(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        probe_name: str,
        timeout: float,
    ) -> bool:
        try:
            query = DNSProtocolManager._build_dns_a_query(probe_name)
            async with asyncio.timeout(timeout):
                writer.write(struct.pack(">H", len(query)) + query)
                await writer.drain()
                (size,) = struct.unpack(">H", await reader.readexactly(2))
                body = await reader.readexactly(size)
        except (ValueError, TimeoutError, asyncio.IncompleteReadError, OSError):
            return False

        if len(body) < len(query):
            return False
        flags, questions = struct.unpack_from(">HH", body, 2)
        return (
            body[:2] == query[:2]
            and flags & 0xFA00 == 0x8000
            and questions == 1
            and body[12 : len(query)].lower() == query[12:].lower()
            and flags & 0x000F in (0, 3)
        )

    async def check_resolver_health(
        self, resolver: UpstreamResolver
    ) -> ResolverHealthStatus:
        start = time.monotonic()
        reachable = False
        tls_valid = None
        resolves: bool | None = None
        probe_status: Literal["ok", "failed", "disabled", "skipped"] = "skipped"
        dns_cfg = _get_dns_config()
        health_timeout = dns_cfg.DNS_HEALTH_CHECK_TIMEOUT
        settings = await self.get_settings()
        probe_name = (settings.dot_health_probe_name or "").strip()
        probe_timeout = min(2.0, max(0.5, health_timeout / 2.0))

        try:
            if resolver.protocol == UpstreamProtocol.DOT:
                ssl_ctx = ssl.create_default_context()
                from ...certificates.ssl_manager import apply_strict_tls_options

                apply_strict_tls_options(ssl_ctx)
                ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        resolver.address,
                        resolver.port,
                        ssl=ssl_ctx,
                        server_hostname=resolver.tls_hostname,
                    ),
                    timeout=health_timeout,
                )
                reachable = True
                tls_valid = True
                try:
                    if probe_name:
                        resolves = await self._probe_dot_resolves(
                            reader, writer, probe_name, probe_timeout
                        )
                        probe_status = "ok" if resolves else "failed"
                    else:
                        probe_status = "disabled"
                finally:
                    writer.close()
                await writer.wait_closed()
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(resolver.address, resolver.port),
                    timeout=health_timeout,
                )
                writer.close()
                await writer.wait_closed()
                reachable = True

        except ssl.SSLError:
            reachable = True
            tls_valid = False
        except Exception:
            reachable = False

        latency_ms = (time.monotonic() - start) * 1000

        return ResolverHealthStatus(
            resolver_id=resolver.resolver_id,
            address=resolver.address,
            reachable=reachable,
            latency_ms=round(latency_ms, 1) if reachable else None,
            tls_valid=tls_valid,
            resolves=resolves,
            probe_status=probe_status,
        )

    async def check_all_resolvers_health(self) -> list[ResolverHealthStatus]:
        settings = await self.get_settings()
        enabled = [r for r in settings.upstream_resolvers if r.enabled]

        tasks = [self.check_resolver_health(r) for r in enabled]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        health_list = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                health_list.append(
                    ResolverHealthStatus(
                        resolver_id=enabled[i].resolver_id,
                        address=enabled[i].address,
                        reachable=False,
                    )
                )
            else:
                health_list.append(result)

        return health_list

    async def get_dnssec_status(self) -> DNSSECStatus:
        settings = await self.get_settings()

        anchor_file = Path(_get_dns_config().UNBOUND_TRUST_ANCHOR_PATH)
        anchor_exists = anchor_file.exists()
        anchor_age_hours = None

        if anchor_exists:
            try:
                mtime = anchor_file.stat().st_mtime
                anchor_age_hours = (time.time() - mtime) / 3600.0
                anchor_age_hours = round(anchor_age_hours, 1)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        totals = await self.dnssec_counter_totals()
        validated = totals.get("secure", 0)
        bogus = totals.get("bogus", 0)
        insecure = totals.get("insecure", 0)

        return DNSSECStatus(
            enabled=settings.dnssec_enabled,
            mode=settings.dnssec_mode,
            trust_anchor_exists=anchor_exists,
            trust_anchor_age_hours=anchor_age_hours,
            domain_insecure_count=len(settings.domain_insecure_list),
            num_queries_validated=validated,
            num_queries_bogus=bogus,
            num_queries_insecure=insecure,
        )

    async def _read_unbound_dnssec_counters(self) -> dict[str, int] | None:
        try:
            from ...infrastructure.system.privileged import priv_command_argv

            returncode, stdout, stderr = await run_command_with_timeout(
                priv_command_argv("unbound-control", "stats_noreset"),
                timeout=10.0,
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
            return None
        if returncode != 0:
            return None
        counters = dict.fromkeys(_DNSSEC_COUNTERS, 0)
        for line in stdout.decode().splitlines():
            name, _, value = line.partition("=")
            field = name.removeprefix("num.answer.")
            if name.startswith("num.answer.") and field in counters:
                try:
                    counters[field] = int(value)
                except ValueError:
                    continue
        return counters

    async def dnssec_counter_totals(self) -> dict[str, int]:
        current = await self._read_unbound_dnssec_counters()
        try:
            state = await db.get(_DNSSEC_COUNTERS_KEY)
        except Exception:
            state = None
        base, last = _dnssec_state_parts(state)
        if current is None:
            return {k: base[k] + last[k] for k in _DNSSEC_COUNTERS}
        return {
            k: base[k] + (last[k] if current[k] < last[k] else 0) + current[k]
            for k in _DNSSEC_COUNTERS
        }

    async def sample_dnssec_counters(self) -> None:
        current = await self._read_unbound_dnssec_counters()
        if current is None:
            return
        try:
            state = await db.get(_DNSSEC_COUNTERS_KEY)
            base, last = _dnssec_state_parts(state)
            for k in _DNSSEC_COUNTERS:
                if current[k] < last[k]:
                    base[k] += last[k]
            await db.set(_DNSSEC_COUNTERS_KEY, {"base": base, "last": current})
        except Exception as exc:
            get_module_logger(__name__).warning(f"DNSSEC counters sample failed: {exc}")

    async def update_trust_anchor(self) -> tuple[bool, str]:
        try:
            returncode, stdout, stderr = await run_command_with_timeout(
                [
                    "doas",
                    "/usr/sbin/unbound-anchor",
                    "-a",
                    _get_dns_config().UNBOUND_TRUST_ANCHOR_PATH,
                ],
                timeout=30.0,
            )
            if returncode in (0, 1):
                get_module_logger(__name__).info("Trust anchor updated successfully")
                return (True, "Trust anchor updated")
            return (False, stderr.decode() if stderr else "unbound-anchor failed")
        except Exception as e:
            return (False, str(e))

    async def get_status(self) -> DNSProtocolStatus:
        settings = await self.get_settings()
        dnssec_status = await self.get_dnssec_status()

        resolver_health = await self.check_all_resolvers_health()

        unbound_running = False
        unbound_version = None
        try:
            from ...infrastructure.system.privileged import priv_command_argv

            returncode, stdout, stderr = await run_command_with_timeout(
                priv_command_argv("unbound-control", "status"), timeout=5.0
            )
            unbound_running = returncode == 0
            if unbound_running:
                for line in stdout.decode().splitlines():
                    if "version" in line.lower():
                        unbound_version = line.split()[-1] if line.split() else None
                        break
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        doh_active = False
        doq_active = False
        if unbound_running:
            _, _, doh_conf, doq_conf, _ = _get_conf_paths()
            doh_active = _conf_serves(doh_conf, "https-port")
            doq_active = _conf_serves(doq_conf, "quic-port")

        zone_info = await load_zone_net_info()
        flat_mode = is_flat_mode()
        doq_supported = unbound_supports_doq_server()
        doh_bridges = _enumerate_zone_listeners(
            settings.doh_server_zones,
            build_listener_plan(
                settings.doh_server_zones, zone_info=zone_info, flat_mode=flat_mode
            ),
        )
        doq_bridges = _enumerate_zone_listeners(
            settings.doq_server_zones if doq_supported else [],
            build_listener_plan(
                settings.doq_server_zones, zone_info=zone_info, flat_mode=flat_mode
            ),
        )

        return DNSProtocolStatus(
            active_protocol=settings.upstream_protocol,
            doh_server_active=doh_active,
            doq_server_active=doq_active,
            doh_listener_bridges=doh_bridges,
            doq_listener_bridges=doq_bridges,
            doq_server_supported=doq_supported,
            network_mode="flat" if flat_mode else "vlan",
            upstream_resolvers=resolver_health,
            dnssec=dnssec_status,
            unbound_running=unbound_running,
            unbound_version=unbound_version,
        )


def _dnssec_state_parts(state: Any) -> tuple[dict[str, int], dict[str, int]]:
    parts = []
    for name in ("base", "last"):
        raw = state.get(name) if isinstance(state, dict) else None
        raw = raw if isinstance(raw, dict) else {}
        parts.append(
            {
                k: int(raw[k]) if isinstance(raw.get(k), int) else 0
                for k in _DNSSEC_COUNTERS
            }
        )
    return parts[0], parts[1]


dns_protocol_manager = DNSProtocolManager()

__all__ = [
    "RESOLVER_PRESETS",
    "DNSProtocolManager",
    "dns_protocol_manager",
]
