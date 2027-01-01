import asyncio
import time
from datetime import UTC, datetime
from functools import partial

from .access_status import (
    ai_access_snapshot,
    ai_usage_snapshot,
    internet_access_snapshot,
)
from .account_status import (
    current_admin_auth_snapshot,
    role_snapshot,
    session_check_snapshot,
    session_snapshot,
)
from .api_listener_status import admin_wan_listener_snapshot, api_listener_snapshot
from .assistant_models import TRAFFIC_SUMMARY_OPERATIONS, TrafficClass
from .audit_view_status import audit_event_types_snapshot, audit_viewer_snapshot
from .backup_destination_status import (
    backup_destination_snapshot,
    backup_warning_snapshot,
)
from .backup_storage import local_backup_storage_snapshot
from .browser_call_protection import call_protection_settings
from .browser_filter_status import browser_filter_catalog_snapshot
from .browser_only_status import browser_only_snapshot
from .browser_posture_status import browser_posture_snapshot
from .certificate_inventory import (
    ca_backup_inventory_snapshot,
    device_service_certificate_inventory_snapshot,
    issued_certificate_detail_snapshot,
    issued_certificate_inventory_snapshot,
    local_certificate_inventory_snapshot,
)
from .clock_source_status import clock_nts_status, clock_source_status
from .clock_sync_status import boot_clock_reference, clock_sync_status
from .config_value_status import config_value_snapshot
from .connectivity_status import (
    bridge_health_snapshot,
    failover_snapshot,
    guest_wifi_policy_snapshot,
    loop_guard_snapshot,
    managed_switch_snapshot,
    named_bridge_snapshot,
    topology_snapshot,
    wan_failover_event_snapshot,
    wifi_channel_countries_snapshot,
    wifi_client_isolation_snapshot,
    wifi_client_limits_snapshot,
    wifi_clients_snapshot,
    wifi_country_channels_snapshot,
    wifi_health_snapshot,
    wifi_pmf_snapshot,
    wifi_radio_snapshot,
    wifi_regulatory_snapshot,
    wifi_security_modes_snapshot,
    wifi_security_snapshot,
    wifi_setup_prompt_snapshot,
    wifi_snapshot,
    wifi_ssid_visibility_snapshot,
    wifi_transmit_power_snapshot,
    wired_ports_snapshot,
)
from .continuity_status import (
    boot_archive_staging_status,
    boot_configuration_status,
    boot_media_watchdog_status,
    configuration_save_status,
    hardware_status,
    lbu_drift_status,
    log_sync_status,
    redis_memory_status,
    router_memory_status,
    router_storage_status,
    service_diagnostics_snapshot,
    service_guard_status,
    watchdog_status,
)
from .cron_schedules import (
    logrotate_snapshot,
    maintenance_launch_snapshot,
    maintenance_schedule_snapshot,
)
from .device_dns import client_dns_observation
from .device_inventory_status import (
    available_device_tags_snapshot,
    device_merge_proposals_snapshot,
    device_stream_snapshot,
)
from .device_observations import (
    isolation_snapshot,
    pending_device_snapshot,
    requester_wifi_snapshot,
)
from .dhcp_pool_status import (
    admin_static_pool_snapshot,
    dhcp_gateway_options,
    dhcp_lease_duration,
    dhcp_lease_limit,
    dhcp_pool_status,
)
from .dispatcher import (
    ExecutionResult,
    egress_ipv4_snapshot,
    egress_ipv6_snapshot,
    ipv6_delegation_snapshot,
    network_snapshot,
    public_ipv4_snapshot,
    wan_address_snapshot,
    wan_connection_snapshot,
    wan_ipv4_subnet_snapshot,
    wan_ipv6_snapshot,
    wan_uplink_addresses_snapshot,
)
from .dns_apply_status import dns_filter_apply_snapshot
from .dns_catalog_status import dns_catalog_snapshot
from .dns_category_views import (
    dns_categories_snapshot,
    dns_category_detail_snapshot,
    dns_category_source_detail_snapshot,
    dns_category_sources_snapshot,
)
from .dns_conditional_status import (
    dns_conditional_activations_snapshot,
    dns_conditional_presets_snapshot,
    dns_conditional_snapshot,
)
from .dns_list_status import (
    dns_list_assignments_snapshot,
    dns_named_list_detail_snapshot,
    dns_named_lists_snapshot,
)
from .dns_override_status import (
    dns_custom_domains_snapshot,
    dns_device_overrides_snapshot,
)
from .dns_path_status import (
    dns_path_snapshot,
    dns_watchdog_incident_snapshot,
    dns_watchdog_snapshot,
)
from .dns_policy_views import (
    dns_policy_assignments_snapshot,
    dns_policy_detail_snapshot,
)
from .dns_preview import dns_preview
from .dns_protocol_status import (
    dns_protocol_audit_snapshot,
    dns_rebinding_snapshot,
    dns_resolver_presets_snapshot,
    dns_upstream_encryption_snapshot,
    dns_upstream_resolvers_snapshot,
    dnssec_exceptions_snapshot,
)
from .dns_query_volume import dns_query_volume_snapshot
from .dns_runtime_observations import (
    dns_c2_suspects_snapshot,
    dns_ech_observations_snapshot,
    dns_refresh_jobs_snapshot,
)
from .dns_subscribed_sources import (
    dns_subscribed_source_detail_snapshot,
    dns_subscribed_sources_snapshot,
)
from .encrypted_dns_status import encrypted_dns_status_snapshot
from .geoblock_status import geoblock_snapshot
from .household_status import household_snapshot
from .internet_diagnostics import internet_diagnostics_snapshot
from .ips_history import ips_drop_history_snapshot
from .lan_address_status import router_lan_ipv4_snapshot, router_lan_ipv6_snapshot
from .loop_guard_history import loop_guard_history_snapshot
from .metric_history_status import metric_history_snapshot
from .nat_status import port_forwarding_snapshot
from .network_map_status import (
    connection_rule_audit_snapshot,
    network_map_online_devices,
    network_map_online_snapshot,
    network_map_overview_snapshot,
    saved_connection_rules_snapshot,
)
from .network_observations import (
    api_address_snapshot,
    api_network_snapshot,
    traffic_snapshot,
)
from .news_status import news_snapshot, news_sources_snapshot
from .operations_status import (
    admin_alert_settings_snapshot,
    audit_integrity_snapshot,
    audit_snapshot,
    certificate_pin_audit_snapshot,
    native_notification_devices_snapshot,
    notification_channels_snapshot,
    notification_delivery_snapshot,
    notification_recipients_snapshot,
    notification_snapshot,
    package_update_snapshot,
    push_coverage_snapshot,
    push_protection_rules_snapshot,
    settings_change_snapshot,
    sign_in_audit_snapshot,
    ssh_access_snapshot,
    ssh_sessions_snapshot,
    ssh_sign_in_audit_snapshot,
    system_update_snapshot,
    update_download_space_snapshot,
    update_schedule_snapshot,
    update_snapshot,
    vulnerability_snapshot,
    wan_change_snapshot,
    web_push_subscriptions_snapshot,
)
from .p2p_status import p2p_snapshot
from .peripheral_status import (
    camera_grid_snapshot,
    cameras_snapshot,
    mdns_firewall_snapshot,
    mdns_operator_settings_snapshot,
    printing_config_snapshot,
    printing_devices_snapshot,
    printing_jobs_snapshot,
    printing_snapshot,
    smart_home_devices_snapshot,
    smart_home_snapshot,
    smart_home_zone_snapshot,
)
from .policy_rule_status import policy_rule_snapshot
from .port_diagnostics import wired_port_diagnostics_snapshot
from .power_action_status import power_action_snapshot
from .process_resources import gadnet_process_memory, router_load_status
from .protection_status import (
    admin_mtls_snapshot,
    client_tls_snapshot,
    client_tls_version_snapshot,
    pq_tls_snapshot,
    pqc_snapshot,
    recovery_generation_snapshot,
    recovery_snapshot,
    retention_snapshot,
)
from .push_test_status import push_test_delivery_snapshot
from .remote_status import (
    browser_relay_snapshot,
    ddns_snapshot,
    vpn_client_access_snapshot,
    vpn_handshake_snapshot,
    wireguard_maintenance_snapshot,
    wireguard_server_snapshot,
    wireguard_snapshot,
)
from .retention_cleanup import retention_cleanup_snapshot
from .retention_evidence import retention_evidence_snapshot
from .role_status import role_settings_snapshot
from .router_summary import router_configuration_snapshot
from .routing_status import (
    bgp_peer_snapshot,
    destination_route_snapshot,
    frr_blackhole_snapshot,
    frr_peers_snapshot,
    frr_snapshot,
    ospf_or_bfd_peer_snapshot,
    policy_routing_snapshot,
    wan_gateway_snapshot,
    wan_sqm_snapshot,
)
from .safe_search_status import safe_search_snapshot
from .security_status import (
    anomaly_alerts_snapshot,
    anomaly_model_snapshot,
    anomaly_snapshot,
    anomaly_trend_snapshot,
    dashboard_health_snapshot,
    dhcp_runtime_snapshot,
    dns_protection_snapshot,
    dns_runtime_snapshot,
    dnssec_path_snapshot,
    dnssec_rejection_snapshot,
    dnssec_runtime_snapshot,
    dot_upstream_snapshot,
    firewall_backend_snapshot,
    firewall_health_snapshot,
    health_check_settings_snapshot,
    ips_blocked_snapshot,
    ips_config_snapshot,
    latest_anomaly_alert_snapshot,
    redis_health_snapshot,
    sni_observations_snapshot,
    sni_snapshot,
    zone_enforcement_snapshot,
    zone_ipv6_warnings_snapshot,
)
from .service import command_lock, is_enabled, speech_lock, voice_feedback_enabled
from .software_inventory_status import software_inventory_snapshot
from .startup_diagnostics import admin_readiness_snapshot, startup_status_snapshot
from .status_sources import optional_read
from .stt import whisper_stt
from .threat_ip_status import (
    threat_ip_history_snapshot,
    threat_ip_member_snapshot,
    threat_ip_snapshot,
    threat_ip_sources_snapshot,
)
from .tls_fingerprint_status import (
    tls_fingerprint_entries_snapshot,
    tls_fingerprint_entry_snapshot,
    tls_fingerprint_feeds_snapshot,
    tls_fingerprint_firewall_snapshot,
    tls_fingerprint_observed_snapshot,
    tls_fingerprint_snapshot,
    tls_fingerprint_statistics_snapshot,
)
from .tts import VoiceLanguage, VoiceProbe, piper_tts
from .update_availability import (
    live_update_offer_snapshot,
    update_availability_snapshot,
    update_server_registration_snapshot,
)
from .update_bundle import update_bundle_snapshot
from .update_offer_status import (
    offline_update_package_snapshot,
    update_comparison_snapshot,
    update_key_snapshot,
)
from .update_outcome import update_outcome_snapshot
from .update_reboot_status import update_reboot_snapshot
from .update_rollback_status import update_rollback_snapshot
from .vpn_kill_switch import vpn_kill_switch_snapshot
from .wan_dhcp_lease import wan_dhcp_lease_snapshot
from .wan_input_status import admin_wan_access_snapshot, admin_wan_input_snapshot
from .wan_mtu import wan_interface_mtu_snapshot
from .wan_packet_status import wan_live_traffic_snapshot, wan_packet_status_snapshot
from .wired_port_status import wired_port_status_snapshot
from .zone_inventory_status import (
    zone_configuration_snapshot,
    zone_labels_snapshot,
    zone_statistics_snapshot,
)
from .zone_matrix_status import zone_matrix_snapshot


def _utc_timestamp(value: object) -> str | None:
    if type(value) is not int or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, UTC).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def _job_result(value: object) -> dict:
    if not isinstance(value, dict) or type(value.get("ok")) is not bool:
        return {"status": "not_reported"}
    return {
        "status": "passed" if value["ok"] else "failed",
        "completed_at": _utc_timestamp(value.get("at")),
    }


def _job_description(record: dict, language: str) -> str:
    translations = {
        "passed": ("powodzenie", "passed"),
        "failed": ("niepowodzenie", "failed"),
        "not_reported": ("brak wyniku", "no result"),
    }
    description = translations[record["status"]][language == "en"]
    if at := record.get("completed_at"):
        description += f" ({at})"
    return description


_RESTORE_MANIFEST = {
    "signed": (
        "podpis i sumy kontrolne potwierdzone",
        "signature and checksums verified",
    ),
    "integrity_only": (
        "sumy kontrolne potwierdzone, podpis bez weryfikacji",
        "checksums verified, signature unchecked",
    ),
    "failed": ("weryfikacja nie powiodła się", "verification failed"),
    "not_checked": (
        "weryfikacja nie została wykonana",
        "verification was not performed",
    ),
}
_RESTORE_SANDBOX = {
    "loaded": ("migawka wczytana", "snapshot loaded"),
    "failed": ("nie udało się wczytać migawki", "snapshot load failed"),
    "not_checked": (
        "wczytywanie nie zostało sprawdzone",
        "snapshot loading was not tested",
    ),
}


def _restore_evidence(raw: object, completed_at: str | None) -> dict:
    if not isinstance(raw, dict):
        return {}
    evidence = {}
    manifest = raw.get("manifest_verification")
    if isinstance(manifest, str) and manifest in _RESTORE_MANIFEST:
        evidence["manifest_verification"] = manifest
    sandbox = raw.get("sandbox_redis")
    if isinstance(sandbox, str) and sandbox in _RESTORE_SANDBOX:
        evidence["sandbox_redis"] = sandbox
    snapshot = raw.get("snapshot_iso")
    if (
        manifest in ("signed", "integrity_only")
        and isinstance(snapshot, str)
        and completed_at is not None
    ):
        try:
            stamp = datetime.fromisoformat(snapshot)
            if stamp.tzinfo is not None and stamp <= datetime.fromisoformat(
                completed_at
            ):
                evidence["snapshot_at"] = stamp.astimezone(UTC).isoformat()
        except (ValueError, OverflowError):
            pass
    return evidence


_BACKUP_PROGRESS_PHASES = {
    "prepare": ("przygotowanie", "preparation"),
    "logs": ("dzienniki", "logs"),
    "config": ("konfiguracja", "configuration"),
    "keys": ("klucze", "keys"),
    "database": ("baza danych", "database"),
    "diagnostics": ("diagnostyka", "diagnostics"),
    "seal": ("zabezpieczanie kopii", "sealing the backup"),
}


def _backup_progress(value: object, running: bool) -> dict | None:
    if not running or not isinstance(value, dict) or value.get("running") is not True:
        return None
    phase = value.get("phase")
    completed, total = value.get("completed"), value.get("total")
    if (
        not isinstance(phase, str)
        or phase not in _BACKUP_PROGRESS_PHASES
        or type(completed) is not int
        or type(total) is not int
        or not 0 <= completed <= total
        or total <= 0
    ):
        return None
    return {"phase": phase, "completed": completed, "total": total}


async def backup_snapshot(language: str) -> ExecutionResult:
    from ..routes.maintenance import backup_status

    snapshot = await backup_status()
    backup = _job_result(snapshot.get("nightly"))
    raw_restore = snapshot.get("restore_test")
    restore = _job_result(raw_restore)
    running = snapshot.get("running") is True
    progress = _backup_progress(snapshot.get("progress"), running)
    interrupted_or_failed = bool(snapshot.get("run_error")) and not running
    pl = language == "pl"
    lines = []
    if running:
        lines.append(
            "Trwa tworzenie kopii zapasowej." if pl else "A backup is running."
        )
        if progress is not None:
            phase = _BACKUP_PROGRESS_PHASES[progress["phase"]][not pl]
            completed, total = progress["completed"], progress["total"]
            lines.append(
                f"Etap: {phase}. Ukończono {completed} z {total} etapów."
                if pl
                else f"Stage: {phase}. Completed {completed} of {total} stages."
            )
    elif interrupted_or_failed:
        lines.append(
            "Panel zgłasza błąd lub przerwanie tworzenia kopii."
            if pl
            else "The panel reports a failed or interrupted backup attempt."
        )
    backup_text = _job_description(backup, language)
    restore_text = _job_description(restore, language)
    lines += [
        (
            f"Ostatni zapisany wynik kopii routera — {backup_text}."
            if pl
            else f"Last recorded router backup result — {backup_text}."
        ),
        (
            f"Test odtworzenia kopii poza routerem — {restore_text}."
            if pl
            else f"Off-device restore test — {restore_text}."
        ),
    ]
    if restore["status"] != "not_reported":
        evidence = _restore_evidence(raw_restore, restore.get("completed_at"))
        restore.update(evidence)
        if manifest := evidence.get("manifest_verification"):
            label = "Manifest kopii" if pl else "Backup manifest"
            lines.append(f"{label} — {_RESTORE_MANIFEST[manifest][not pl]}.")
        if sandbox := evidence.get("sandbox_redis"):
            label = "Testowy Redis" if pl else "Sandbox Redis"
            lines.append(f"{label} — {_RESTORE_SANDBOX[sandbox][not pl]}.")
        if stamp := evidence.get("snapshot_at"):
            label = "Data migawki z manifestu" if pl else "Snapshot time in manifest"
            lines.append(f"{label} — {stamp}.")
        if not evidence:
            lines.append(
                "Zakres weryfikacji nie został zapisany."
                if pl
                else "The verification scope was not recorded."
            )
    message = "\n".join(lines)
    return ExecutionResult(
        success=running
        or interrupted_or_failed
        or any(job["status"] != "not_reported" for job in (backup, restore)),
        action="get_backup_status",
        message=message,
        speech_text=message,
        details={
            "last_backup": backup,
            "offsite_restore_test": restore,
            "running": running,
            "run_failed_or_interrupted": interrupted_or_failed,
            "progress": progress,
        },
    )


def _offsite_job_result(value: object, now: int) -> dict:
    if (
        not isinstance(value, dict)
        or type(at := value.get("at")) is not int
        or at > now
    ):
        return {"status": "not_reported"}
    record = _job_result(value)
    if not record.get("completed_at"):
        return {"status": "not_reported"}
    return record


async def offsite_backup_snapshot(language: str) -> ExecutionResult:
    from ..routes.maintenance import offsite_backup_status

    en = language == "en"
    snapshot = await optional_read(
        asyncio.to_thread(offsite_backup_status), timeout=2.0
    )
    lines = []
    details = {}
    now = int(time.time())
    for channel, label in (("ssh", "SSH"), ("s3", "S3")):
        row = (snapshot or {}).get(channel, {})
        configured = row.get("configured")
        if configured is not True:
            if configured is False:
                status = "not configured" if en else "nieskonfigurowana"
            else:
                status = "reading unavailable" if en else "odczyt niedostępny"
            details[channel] = {"configured": configured}
            lines.append(f"{label} — {status}.")
            continue

        attempt = _offsite_job_result(row.get("attempt"), now)
        success = _offsite_job_result(row.get("success"), now)
        last_success = max(
            (
                record["completed_at"]
                for record in (success, attempt)
                if record["status"] == "passed"
            ),
            default=None,
        )
        details[channel] = {
            "configured": True,
            "last_attempt": attempt,
            "last_success_at": last_success,
        }
        attempt_text = _job_description(attempt, language)
        seen_success = last_success or ("no record" if en else "brak zapisu")
        lines.append(
            f"{label} — last recorded attempt: {attempt_text}. Last recorded successful transfer: {seen_success}."
            if en
            else f"{label} — ostatnia zapisana próba: {attempt_text}. Ostatni zapisany udany transfer: {seen_success}."
        )
    lines.append(
        "Current copy availability and restore capability remain unverified."
        if en
        else "Dostępność kopii i możliwość jej odtworzenia pozostają niezweryfikowane."
    )
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_offsite_backup_status",
        success=any(row["configured"] is not None for row in details.values()),
        message=message,
        speech_text=message,
        details={"destinations": details},
    )


def _verified_s3_restore(value: object, now: int) -> dict[str, str] | None:
    job = _offsite_job_result(value, now)
    if job["status"] != "passed":
        return None
    completed = job["completed_at"]
    evidence = _restore_evidence(value, completed)
    if (
        evidence.get("manifest_verification") == "signed"
        and evidence.get("sandbox_redis") == "loaded"
        and (snapshot := evidence.get("snapshot_at"))
    ):
        return {"tested_at": completed, "snapshot_at": snapshot}
    return None


async def verified_recovery_point_snapshot(language: str) -> ExecutionResult:
    from ..routes.maintenance import restore_rehearsal_status

    en = language == "en"
    records = await optional_read(
        asyncio.to_thread(restore_rehearsal_status), timeout=0.8
    )
    lines = []
    details = {}
    success = False
    if records is not None:
        now = int(time.time())
        latest = _offsite_job_result(records["latest"], now)
        unavailable = records.get("unavailable_records", [])
        verified = max(
            (
                attempt
                for key in ("latest", "verified")
                if (attempt := _verified_s3_restore(records[key], now)) is not None
            ),
            key=lambda row: row["tested_at"],
            default=None,
        )
        details = {
            "s3_configured": records["s3_configured"],
            "latest_test": latest,
            "verified_recovery_point": verified,
            "verified_snapshot_age_seconds": None,
            "unavailable_records": unavailable,
        }
        success = (
            not unavailable
            or verified is not None
            or latest["status"] != "not_reported"
        )
        if verified:
            stamp = verified["snapshot_at"]
            age = now - int(datetime.fromisoformat(stamp).timestamp())
            details["verified_snapshot_age_seconds"] = age
            days, hours = divmod(age // 3600, 24)
            minutes = age // 60 % 60
            lines.append(
                f"The last verified S3 Redis snapshot is from {stamp}. Age: {days} d {hours} h {minutes} min."
                if en
                else f"Ostatnia zweryfikowana migawka Redis na S3 pochodzi z {stamp}. Ma {days} d {hours} godz. {minutes} min."
            )
        elif unavailable:
            lines.append(
                "The verified recovery point could not be established from the readable records."
                if en
                else "Dostępne zapisy nie wystarczają do ustalenia zweryfikowanego punktu odzyskiwania."
            )
        else:
            lines.append(
                "There is no recorded S3 Redis snapshot with a verified signature and a passed restore test."
                if en
                else "Brak zapisanej migawki Redis na S3 z potwierdzonym podpisem i udanym testem odtworzenia."
            )
        if "latest" in unavailable:
            lines.append(
                "The latest restore test record is unavailable."
                if en
                else "Zapis ostatniego testu odtworzenia jest niedostępny."
            )
        elif latest["status"] != "not_reported":
            label = (
                "Last recorded restore test"
                if en
                else "Ostatni zapisany test odtworzenia"
            )
            lines.append(f"{label} — {_job_description(latest, language)}.")
        if "verified" in unavailable:
            lines.append(
                "The retained verified-test record is unavailable."
                if en
                else "Zachowany zapis zweryfikowanego testu jest niedostępny."
            )
        if records["s3_configured"] is False:
            lines.append(
                "S3 is currently unconfigured."
                if en
                else "S3 jest obecnie nieskonfigurowane."
            )
        elif records["s3_configured"] is None:
            lines.append(
                "The current S3 configuration could not be verified."
                if en
                else "Nie udało się potwierdzić bieżącej konfiguracji S3."
            )
    else:
        lines.append(
            "The restore rehearsal records are unavailable."
            if en
            else "Wyniki prób odtworzenia są niedostępne."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_verified_recovery_point",
        success=success,
        message=message,
        speech_text=message,
        details=details,
    )


async def recovery_objectives_snapshot(language: str) -> ExecutionResult:
    evidence = await verified_recovery_point_snapshot(language)
    if language == "en":
        heading = (
            "The router’s restore records contain no configured RPO or RTO. "
            "The verified snapshot gives an age for Redis data. A full router "
            "recovery duration is unavailable."
        )
    else:
        heading = (
            "W zapisach odtworzenia routera brak ustalonych celów RPO i RTO. "
            "Zweryfikowana migawka pozwala określić wiek danych Redisa. "
            "Brak pomiaru czasu przywrócenia całego routera."
        )
    message = f"{heading} {evidence.message}"
    return ExecutionResult(
        action="get_recovery_objectives",
        success=evidence.success,
        message=message,
        speech_text=message,
        details={
            **evidence.details,
            "rpo_target_seconds": None,
            "rto_target_seconds": None,
            "full_recovery_duration_seconds": None,
        },
    )


async def certificate_expiry_snapshot(language: str) -> ExecutionResult:
    from ..routes.maintenance import listener_certificate_status

    snapshot = await asyncio.to_thread(listener_certificate_status)
    return _certificate_expiry_result(
        "get_certificate_expiry",
        snapshot["expires"],
        (
            ("server", "Panel administratora", "Admin panel"),
            ("household", "Panel domowników", "Household portal"),
        ),
        (
            "Certyfikaty HTTPS zapisane na routerze.",
            "HTTPS certificates stored on the router.",
        ),
        language,
    )


async def ca_certificate_expiry_snapshot(language: str) -> ExecutionResult:
    from ..routes.maintenance import internal_ca_expiry

    snapshot = await optional_read(asyncio.to_thread(internal_ca_expiry))
    return _certificate_expiry_result(
        "get_ca_certificate_expiry",
        snapshot or {},
        (
            ("root", "Główny CA", "Root CA"),
            ("intermediate", "Pośredni CA", "Intermediate CA"),
        ),
        (
            "Klasyczne certyfikaty CA zapisane na routerze.",
            "Classical CA certificates stored on the router.",
        ),
        language,
    )


async def pq_certificate_expiry_snapshot(language: str) -> ExecutionResult:
    from ..routes.maintenance import pq_certificate_expiry

    snapshot = await optional_read(asyncio.to_thread(pq_certificate_expiry))
    return _certificate_expiry_result(
        "get_pq_certificate_expiry",
        snapshot or {},
        (
            ("root", "Główny CA", "Root CA"),
            ("intermediate", "Pośredni CA", "Intermediate CA"),
            ("server", "Certyfikat serwera PQ", "PQ server certificate"),
        ),
        (
            "Daty wygaśnięcia certyfikatów postkwantowych zapisanych na routerze.",
            "Expiry dates for post-quantum certificates stored on the router.",
        ),
        language,
    )


async def admin_certificate_chain_snapshot(language: str) -> ExecutionResult:
    from ...certificates.manager import certificate_manager, inspect_current_ca_chain

    observation = await optional_read(
        asyncio.to_thread(inspect_current_ca_chain, certificate_manager.cert_path)
    )
    match = observation.matches_current_ca if observation is not None else None
    bundled = observation.includes_intermediate if observation is not None else None
    pl = language == "pl"
    if match is None:
        message = (
            "Brak danych do sprawdzenia zapisanego łańcucha certyfikatu panelu administratora."
            if pl
            else "The stored admin panel certificate chain could not be checked."
        )
    elif match:
        message = (
            "Zapisany certyfikat panelu administratora ma poprawną ścieżkę podpisów do lokalnego CA."
            if pl
            else "The stored admin panel certificate has a matching signature chain to the local CA."
        )
        if bundled is False:
            message += (
                " W pliku brakuje certyfikatu pośredniego."
                if pl
                else " The file omits the intermediate certificate."
            )
    else:
        message = (
            "Zapisany łańcuch certyfikatu panelu administratora jest niespójny z lokalnym CA."
            if pl
            else "The stored admin panel certificate chain does not match the local CA."
        )
    return ExecutionResult(
        action="get_admin_certificate_chain",
        success=match is not None,
        message=message,
        speech_text=message,
        details={"matches_current_ca": match, "includes_intermediate": bundled},
    )


async def distributed_ca_snapshot(language: str) -> ExecutionResult:
    from ..routes.maintenance import captive_portal_root_matches_signing_ca

    match = await optional_read(
        asyncio.to_thread(captive_portal_root_matches_signing_ca)
    )
    messages = {
        True: (
            "Plik głównego certyfikatu CA do pobrania w portalu konfiguracji jest zgodny z głównym CA routera.",
            "The file configured for the setup portal's Root CA download matches the router's signing root certificate.",
        ),
        False: (
            "Plik głównego certyfikatu CA do pobrania w portalu konfiguracji różni się od głównego CA routera.",
            "The file configured for the setup portal's Root CA download differs from the router's signing root certificate.",
        ),
        None: (
            "Brak danych do porównania głównego CA portalu konfiguracji z głównym CA routera.",
            "The setup portal's Root CA download could not be compared with the router's signing root.",
        ),
    }
    message = messages[match][language == "en"]
    return ExecutionResult(
        action="get_distributed_ca_status",
        success=match is not None,
        message=message,
        speech_text=message,
        details={"setup_download_matches_signing_root": match},
    )


async def _listener_tls_snapshot(
    language: str, *, household: bool = False
) -> ExecutionResult:
    from ...certificates.live_probe import probe_admin_tls, probe_household_tls

    probe = probe_household_tls if household else probe_admin_tls
    observation = await optional_read(asyncio.to_thread(probe))
    state = observation.status if observation is not None else "unavailable"
    en = language == "en"
    name = "household portal" if household else "admin panel"
    polish_name = "portalu domowników" if household else "panelu administratora"
    if observation is not None and state == "verified":
        message = (
            f"The {name} listener's certificate verified over local TLS. It expires {observation.expires_at}."
            if en
            else f"Certyfikat aktywnego nasłuchu {polish_name} przeszedł lokalną weryfikację TLS. Wygasa {observation.expires_at}."
        )
    elif state == "verification_failed":
        message = (
            f"The {name} listener's certificate failed local TLS verification."
            if en
            else f"Certyfikat nasłuchu {polish_name} nie przeszedł lokalnej weryfikacji TLS."
        )
    else:
        message = (
            f"The local TLS probe of the {name} listener is unavailable."
            if en
            else f"Nie udało się przeprowadzić lokalnego testu TLS {polish_name}."
        )
    details: dict[str, str | bool | None] = {
        "status": state,
        "basis": "router_loopback",
    }
    if observation is not None and state == "verified":
        details.update(
            tls_version=observation.version,
            expires_at=observation.expires_at,
            fingerprint_sha256=observation.fingerprint_sha256,
        )
        if household:
            details["certificate_has_ip_sans"] = observation.has_ip_sans
            if observation.has_ip_sans:
                message += (
                    " The certificate includes an IP address in its SAN entries."
                    if en
                    else " Certyfikat zawiera adres IP w polu SAN."
                )
    speech_text = message
    if observation is not None and observation.fingerprint_sha256:
        fingerprint_label = "SHA-256 fingerprint" if en else "Odcisk SHA-256"
        message += f"\n{fingerprint_label} — {observation.fingerprint_sha256}."
    return ExecutionResult(
        action="get_household_tls_status" if household else "get_admin_tls_status",
        success=state != "unavailable",
        message=message,
        speech_text=speech_text,
        details=details,
    )


def _certificate_expiry_result(
    action: str,
    timestamps: dict[str, int | None],
    labels: tuple[tuple[str, str, str], ...],
    headings: tuple[str, str],
    language: str,
) -> ExecutionResult:
    now = time.time()
    pl = language == "pl"
    records = {}
    lines = [headings[not pl]]
    for key, polish, english in labels:
        label = polish if pl else english
        value = timestamps.get(key)
        if type(value) is not int or (expiry := _utc_timestamp(value)) is None:
            records[key] = {"status": "not_reported"}
            lines.append(
                f"{label} — brak daty wygaśnięcia."
                if pl
                else f"{label} — expiry unavailable."
            )
        else:
            expired = value <= now
            records[key] = {
                "status": "expired" if expired else "not_expired",
                "expires_at": expiry,
            }
            status = (
                ("wygasł" if expired else "wygasa")
                if pl
                else ("expired" if expired else "expires")
            )
            lines.append(
                f"{label} — certyfikat {status} {expiry}."
                if pl
                else f"{label} — certificate {status} {expiry}."
            )
    message = "\n".join(lines)
    return ExecutionResult(
        success=any(record["status"] != "not_reported" for record in records.values()),
        action=action,
        message=message,
        speech_text=message,
        details={"certificate_expiry": records},
    )


async def voice_feedback_snapshot(language: str) -> ExecutionResult:
    enabled = voice_feedback_enabled()
    runtime = piper_tts.runtime_status()
    languages = piper_tts.ready_languages() if runtime == "executable" else []
    codes = ", ".join(code.upper() for code in languages)
    pl = language == "pl"
    if pl:
        switch = "włączone" if enabled else "wyłączone"
        message = f"Odczytywanie odpowiedzi jest {switch}."
    else:
        switch = "enabled" if enabled else "disabled"
        message = f"Spoken voice feedback is {switch}."
    if codes:
        message += (
            f" Wykryto silnik Piper i pliki domyślnych głosów dla {codes}."
            if pl
            else f" Piper and the default voice files were found for {codes}."
        )
    elif runtime == "not_executable":
        message += (
            " Konto GADNET nie może uruchomić znalezionego pliku Piper."
            if pl
            else " The GADNET account cannot execute the Piper file."
        )
    elif runtime == "missing":
        message += (
            " Nie wykryto programu Piper."
            if pl
            else " The Piper program was not found."
        )
    else:
        message += (
            " Wykryto silnik Piper. Brak dostępnych plików domyślnych głosów."
            if pl
            else " The Piper program was found. Default voice files are unavailable."
        )
    return ExecutionResult(
        success=True,
        action="get_voice_feedback_status",
        message=message,
        speech_text=message,
        details={
            "voice_feedback": enabled,
            "tts_runtime_detected": runtime != "missing",
            "tts_runtime_executable": runtime == "executable",
            "tts_languages": languages,
        },
    )


async def piper_voice_catalog(language: str) -> ExecutionResult:
    pl = language == "pl"
    runtime_detected = piper_tts.binary_path.is_file()
    voices = [
        {key: voice[key] for key in ("id", "name", "language", "default", "installed")}
        for voice in piper_tts.list_available_voices()
    ]
    installed = []
    for voice in voices:
        if voice["installed"]:
            code = str(voice["language"]).upper()
            default = (", domyślny" if pl else ", default") if voice["default"] else ""
            installed.append(f"{voice['name']} ({code}{default})")
    if not runtime_detected:
        message = (
            "Nie wykryto programu Piper." if pl else "The Piper program was not found."
        )
    elif installed:
        heading = "Wykryte głosy Pipera" if pl else "Detected Piper voices"
        message = f"{heading}: {', '.join(installed)}."
    else:
        message = (
            "Wykryto Piper. Brakuje kompletnych plików głosów."
            if pl
            else "Piper was found. No complete voice files were found."
        )
    return ExecutionResult(
        success=True,
        action="list_piper_voices",
        message=message,
        speech_text=message,
        details={"tts_runtime_detected": runtime_detected, "tts_voices": voices},
    )


_VOICE_SYNTHESIS_MESSAGES = {
    "ok": (
        "Piper wygenerował próbkę dla domyślnego głosu {code}.",
        "Piper generated a sample with the default {code} voice.",
    ),
    "busy": (
        "Silnik głosowy jest zajęty. Spróbuj ponownie za chwilę.",
        "The voice engine is busy. Try again shortly.",
    ),
    "missing_runtime": (
        "Router nie znalazł programu Piper.",
        "The router could not find the Piper executable.",
    ),
    "runtime_not_executable": (
        "Konto GADNET nie może uruchomić znalezionego pliku Piper.",
        "The GADNET account cannot execute the Piper file.",
    ),
    "missing_model": (
        "Router nie znalazł plików domyślnego głosu {code} dla Pipera.",
        "The router could not find Piper's default {code} voice files.",
    ),
    "failed": (
        "Piper nie wygenerował poprawnej próbki dla głosu {code}.",
        "Piper could not generate a valid sample with the {code} voice.",
    ),
}


async def voice_synthesis_snapshot(language: str) -> ExecutionResult:
    selected: VoiceLanguage = "pl" if language == "pl" else "en"
    status: VoiceProbe = "busy"
    if not (command_lock.locked() or speech_lock.locked()):
        async with speech_lock:
            status = await asyncio.to_thread(piper_tts.probe, selected)
    message = _VOICE_SYNTHESIS_MESSAGES[status][selected == "en"].format(
        code=selected.upper()
    )
    return ExecutionResult(
        success=status == "ok",
        action="get_voice_synthesis_health",
        message=message,
        speech_text=message,
        details={
            "status": status,
            "voice_language": selected,
            "voice_feedback": voice_feedback_enabled(),
        },
    )


_SPEECH_RECOGNITION_MESSAGES = {
    "disabled": (
        "Asystent głosowy jest wyłączony w ustawieniach routera.",
        "The voice assistant is disabled in the router settings.",
    ),
    "missing_assets": (
        "Na routerze nie wykryto programu Whisper ani pliku modelu rozpoznawania mowy.",
        "The router did not detect the Whisper executable or speech recognition model.",
    ),
    "missing_runtime": (
        "Na routerze wykryto model, ale brakuje programu Whisper.",
        "The router detected the speech model but is missing the Whisper executable.",
    ),
    "missing_model": (
        "Na routerze wykryto program Whisper, ale brakuje pliku modelu.",
        "The router detected Whisper but is missing the speech recognition model.",
    ),
    "busy": (
        "Rozpoznawanie mowy na routerze jest zajęte.",
        "Speech recognition on the router is busy.",
    ),
    "ready": (
        "Router wykrył program Whisper i model rozpoznawania mowy.",
        "The router detected the local Whisper executable and speech recognition model.",
    ),
}


async def speech_recognition_snapshot(language: str) -> ExecutionResult:
    enabled = is_enabled()
    runtime = whisper_stt.available_runtime()
    model_detected = whisper_stt.model.is_file()
    if not enabled:
        state = "disabled"
    elif runtime is None:
        state = "missing_runtime" if model_detected else "missing_assets"
    elif not model_detected:
        state = "missing_model"
    elif speech_lock.locked():
        state = "busy"
    else:
        state = "ready"
    messages = _SPEECH_RECOGNITION_MESSAGES[state]
    message = (
        f"{messages[0]} Stan mikrofonu i jego uprawnienia sprawdzisz w przeglądarce."
        if language == "pl"
        else f"{messages[1]} Check microphone access in your browser."
    )
    return ExecutionResult(
        success=True,
        action="get_speech_recognition_status",
        message=message,
        speech_text=message,
        details={"state": state, "runtime": runtime, "model_detected": model_detected},
    )


_STATUS_READERS = {
    "get_status": network_snapshot,
    "get_voice_feedback_status": voice_feedback_snapshot,
    "list_piper_voices": piper_voice_catalog,
    "get_voice_synthesis_health": voice_synthesis_snapshot,
    "get_speech_recognition_status": speech_recognition_snapshot,
    "get_internet_diagnostics": internet_diagnostics_snapshot,
    "get_wan_address": wan_address_snapshot,
    "get_router_lan_ipv4": router_lan_ipv4_snapshot,
    "get_router_lan_ipv6": router_lan_ipv6_snapshot,
    "get_wan_ipv4_subnet": wan_ipv4_subnet_snapshot,
    "get_wan_dhcp_lease": wan_dhcp_lease_snapshot,
    "get_wan_interface_mtu": wan_interface_mtu_snapshot,
    "get_wan_packet_status": wan_packet_status_snapshot,
    "get_wan_live_traffic": wan_live_traffic_snapshot,
    "get_wan_uplink_addresses": wan_uplink_addresses_snapshot,
    "get_wan_ipv4_gateway": wan_gateway_snapshot,
    "get_wan_ipv6_gateway": partial(wan_gateway_snapshot, version=6),
    "get_wan_change_status": wan_change_snapshot,
    "get_wan_connection_status": wan_connection_snapshot,
    "get_policy_routing_status": policy_routing_snapshot,
    "get_vpn_kill_switch": vpn_kill_switch_snapshot,
    "get_wan_sqm_status": wan_sqm_snapshot,
    "get_frr_status": frr_snapshot,
    "get_frr_peers": frr_peers_snapshot,
    "get_wan_ipv6_address": wan_ipv6_snapshot,
    "get_ipv6_delegation_status": ipv6_delegation_snapshot,
    "get_zone_ipv6_warnings": zone_ipv6_warnings_snapshot,
    "get_zone_labels": zone_labels_snapshot,
    "get_zone_statistics": zone_statistics_snapshot,
    "get_online_device_count": network_map_online_snapshot,
    "get_online_device_list": network_map_online_devices,
    "get_zone_online_devices": partial(network_map_online_snapshot, by_zone=True),
    "get_public_ipv4": public_ipv4_snapshot,
    "get_egress_ipv4": egress_ipv4_snapshot,
    "get_egress_ipv6": egress_ipv6_snapshot,
    "get_backup_status": backup_snapshot,
    "get_local_backup_storage": local_backup_storage_snapshot,
    "get_offsite_backup_status": offsite_backup_snapshot,
    "get_backup_destinations": backup_destination_snapshot,
    "get_backup_warning_status": backup_warning_snapshot,
    "get_verified_recovery_point": verified_recovery_point_snapshot,
    "get_recovery_objectives": recovery_objectives_snapshot,
    "get_certificate_expiry": certificate_expiry_snapshot,
    "get_issued_certificate_inventory": issued_certificate_inventory_snapshot,
    "get_local_certificate_inventory": local_certificate_inventory_snapshot,
    "get_device_service_certificate_inventory": device_service_certificate_inventory_snapshot,
    "get_ca_backup_inventory": ca_backup_inventory_snapshot,
    "get_ca_certificate_expiry": ca_certificate_expiry_snapshot,
    "get_pq_certificate_expiry": pq_certificate_expiry_snapshot,
    "get_admin_certificate_chain": admin_certificate_chain_snapshot,
    "get_distributed_ca_status": distributed_ca_snapshot,
    "get_admin_tls_status": _listener_tls_snapshot,
    "get_household_tls_status": partial(_listener_tls_snapshot, household=True),
    "get_wifi_status": wifi_snapshot,
    "get_wifi_setup_prompt_status": wifi_setup_prompt_snapshot,
    "get_wifi_clients": wifi_clients_snapshot,
    "get_wifi_security": wifi_security_snapshot,
    "get_wifi_pmf": wifi_pmf_snapshot,
    "get_wifi_radio": wifi_radio_snapshot,
    "get_wifi_regulatory": wifi_regulatory_snapshot,
    "get_wifi_channel_countries": wifi_channel_countries_snapshot,
    "get_wifi_security_modes": wifi_security_modes_snapshot,
    "get_wifi_transmit_power": wifi_transmit_power_snapshot,
    "get_wifi_client_limits": wifi_client_limits_snapshot,
    "get_wifi_ssid_visibility": wifi_ssid_visibility_snapshot,
    "get_wifi_health": wifi_health_snapshot,
    "get_guest_wifi_policy": guest_wifi_policy_snapshot,
    "get_wifi_client_isolation": wifi_client_isolation_snapshot,
    "get_ports_status": wired_ports_snapshot,
    "get_wired_port_diagnostics": wired_port_diagnostics_snapshot,
    "get_managed_switch_status": managed_switch_snapshot,
    "get_pending_devices": pending_device_snapshot,
    "get_device_tag_catalog": available_device_tags_snapshot,
    "get_device_merge_proposals": device_merge_proposals_snapshot,
    "get_device_stream_status": device_stream_snapshot,
    "get_isolation_status": isolation_snapshot,
    "get_failover_status": failover_snapshot,
    "get_wan_failover_event": wan_failover_event_snapshot,
    "get_dns_protection": dns_protection_snapshot,
    "get_dns_runtime": dns_runtime_snapshot,
    "get_dns_query_counts": dns_query_volume_snapshot,
    "get_dns_filter_apply": dns_filter_apply_snapshot,
    "get_dns_upstream_resolvers": dns_upstream_resolvers_snapshot,
    "get_dns_resolver_presets": dns_resolver_presets_snapshot,
    "get_dnssec_exceptions": dnssec_exceptions_snapshot,
    "get_dns_protocol_audit": dns_protocol_audit_snapshot,
    "get_dns_refresh_jobs": dns_refresh_jobs_snapshot,
    "get_dns_ech_observations": dns_ech_observations_snapshot,
    "get_dns_c2_suspects": dns_c2_suspects_snapshot,
    "get_dns_category_statistics": partial(
        dns_catalog_snapshot, "get_dns_category_statistics"
    ),
    "get_dns_categories": dns_categories_snapshot,
    "get_dns_category_sources": dns_category_sources_snapshot,
    "get_dns_subscribed_sources": dns_subscribed_sources_snapshot,
    "get_dns_named_lists": dns_named_lists_snapshot,
    "get_browser_filter_catalog": browser_filter_catalog_snapshot,
    "get_dns_custom_domains": dns_custom_domains_snapshot,
    "get_dns_device_overrides": dns_device_overrides_snapshot,
    "get_dns_list_assignments": dns_list_assignments_snapshot,
    "get_dns_policy_statistics": partial(
        dns_catalog_snapshot, "get_dns_policy_statistics"
    ),
    "get_dns_conditional_status": dns_conditional_snapshot,
    "get_dns_conditional_presets": dns_conditional_presets_snapshot,
    "get_dns_conditional_activations": dns_conditional_activations_snapshot,
    "get_client_safe_search": safe_search_snapshot,
    "get_dns_policy_path": dns_path_snapshot,
    "get_doh_status": partial(encrypted_dns_status_snapshot, protocol="DoH"),
    "get_doq_status": partial(encrypted_dns_status_snapshot, protocol="DoQ"),
    "get_dns_watchdog_status": dns_watchdog_snapshot,
    "get_dns_watchdog_incident": dns_watchdog_incident_snapshot,
    "get_dot_upstream_health": dot_upstream_snapshot,
    "get_dnssec_runtime": dnssec_runtime_snapshot,
    "get_dnssec_rejection": dnssec_rejection_snapshot,
    "get_dnssec_path": dnssec_path_snapshot,
    "get_dhcp_runtime": dhcp_runtime_snapshot,
    "get_dhcp_pool_status": dhcp_pool_status,
    "get_admin_static_pool": admin_static_pool_snapshot,
    "get_dhcp_lease_limit": dhcp_lease_limit,
    "get_dhcp_gateway_options": dhcp_gateway_options,
    "get_dhcp_lease_duration": dhcp_lease_duration,
    "get_router_health": partial(dashboard_health_snapshot, "get_router_health"),
    "get_health_check_settings": health_check_settings_snapshot,
    "get_startup_status": startup_status_snapshot,
    "get_power_action_status": power_action_snapshot,
    "get_admin_readiness": admin_readiness_snapshot,
    "get_hardware_status": hardware_status,
    "get_router_memory_status": router_memory_status,
    "get_router_load_status": router_load_status,
    "get_metric_history": metric_history_snapshot,
    "get_gadnet_process_memory": gadnet_process_memory,
    "get_router_storage_status": router_storage_status,
    "get_boot_media_watchdog_status": boot_media_watchdog_status,
    "get_watchdog_status": watchdog_status,
    "get_clock_sync_status": clock_sync_status,
    "get_boot_clock_reference": boot_clock_reference,
    "get_clock_sources": clock_source_status,
    "get_clock_nts_status": clock_nts_status,
    "get_service_guard_status": service_guard_status,
    "get_service_diagnostics": service_diagnostics_snapshot,
    "get_firewall_health": firewall_health_snapshot,
    "get_zone_enforcement_check": zone_enforcement_snapshot,
    "get_firewall_backend": firewall_backend_snapshot,
    "get_geoblock_status": geoblock_snapshot,
    "get_p2p_block_status": p2p_snapshot,
    "get_threat_ip_status": threat_ip_snapshot,
    "get_port_forwarding_status": port_forwarding_snapshot,
    "get_bridge_health": bridge_health_snapshot,
    "get_loop_guard_status": loop_guard_snapshot,
    "get_loop_guard_history": loop_guard_history_snapshot,
    "get_redis_health": redis_health_snapshot,
    "get_redis_memory_status": redis_memory_status,
    "get_configuration_save_status": configuration_save_status,
    "get_log_sync_status": log_sync_status,
    "get_logrotate_status": logrotate_snapshot,
    "get_configuration_persistence": boot_configuration_status,
    "get_boot_archive_staging": boot_archive_staging_status,
    "get_lbu_drift_status": lbu_drift_status,
    "get_router_configuration": router_configuration_snapshot,
    "get_anomaly_status": anomaly_snapshot,
    "get_ips_config": ips_config_snapshot,
    "get_ips_blocked_inventory": ips_blocked_snapshot,
    "get_ips_drop_history": ips_drop_history_snapshot,
    "get_anomaly_trend": anomaly_trend_snapshot,
    "get_anomaly_alerts": anomaly_alerts_snapshot,
    "get_security_anomaly_alerts": partial(anomaly_alerts_snapshot, security_only=True),
    "get_latest_anomaly_alert": latest_anomaly_alert_snapshot,
    "get_anomaly_model_status": anomaly_model_snapshot,
    "get_sni_status": sni_snapshot,
    "get_sni_observations": sni_observations_snapshot,
    "get_tls_fingerprint_status": tls_fingerprint_snapshot,
    "get_tls_fingerprint_statistics": tls_fingerprint_statistics_snapshot,
    "get_tls_fingerprint_firewall": tls_fingerprint_firewall_snapshot,
    "get_tls_fingerprint_entries": tls_fingerprint_entries_snapshot,
    "get_tls_fingerprint_feeds": tls_fingerprint_feeds_snapshot,
    "get_tls_fingerprint_observed": tls_fingerprint_observed_snapshot,
    "get_ddns_status": ddns_snapshot,
    "get_wireguard_status": wireguard_snapshot,
    "get_wireguard_maintenance_status": wireguard_maintenance_snapshot,
    "get_vpn_client_access": vpn_client_access_snapshot,
    "get_vpn_handshake_status": vpn_handshake_snapshot,
    "get_browser_relay_status": browser_relay_snapshot,
    "get_browser_only_status": browser_only_snapshot,
    "get_browser_posture_requirements": browser_posture_snapshot,
    "get_call_protection_settings": call_protection_settings,
    "get_smart_home_status": smart_home_snapshot,
    "get_smart_home_zone_assignments": smart_home_zone_snapshot,
    "get_smart_home_devices": smart_home_devices_snapshot,
    "get_mdns_operator_settings": mdns_operator_settings_snapshot,
    "get_mdns_firewall_status": mdns_firewall_snapshot,
    "get_cameras_status": cameras_snapshot,
    "get_camera_grid_status": camera_grid_snapshot,
    "get_printing_status": printing_snapshot,
    "get_printing_devices": printing_devices_snapshot,
    "get_printing_config": printing_config_snapshot,
    "get_printing_jobs": printing_jobs_snapshot,
    "get_internet_access_status": internet_access_snapshot,
    "get_ai_access_status": ai_access_snapshot,
    "get_ai_usage": ai_usage_snapshot,
    "get_roles_status": role_snapshot,
    "get_sessions_status": session_snapshot,
    "get_session_check_status": session_check_snapshot,
    "get_update_status": update_snapshot,
    "get_update_outcome": update_outcome_snapshot,
    "get_update_rollback_status": update_rollback_snapshot,
    "get_update_reboot_status": update_reboot_snapshot,
    "get_update_availability": update_availability_snapshot,
    "get_live_update_offer": live_update_offer_snapshot,
    "get_update_server_registration": update_server_registration_snapshot,
    "get_update_keys": update_key_snapshot,
    "get_offline_update_package": offline_update_package_snapshot,
    "get_update_comparison": update_comparison_snapshot,
    "get_vulnerability_status": vulnerability_snapshot,
    "get_security_news_sources": news_sources_snapshot,
    "get_installed_software": software_inventory_snapshot,
    "get_update_download_space": update_download_space_snapshot,
    "get_update_bundle_status": update_bundle_snapshot,
    "get_update_schedule": update_schedule_snapshot,
    "get_package_update_status": package_update_snapshot,
    "get_system_update_status": system_update_snapshot,
    "get_notification_status": notification_snapshot,
    "get_push_protection_rules": push_protection_rules_snapshot,
    "get_notification_recipients": notification_recipients_snapshot,
    "get_native_notification_devices": native_notification_devices_snapshot,
    "get_web_push_subscriptions": web_push_subscriptions_snapshot,
    "get_push_coverage": push_coverage_snapshot,
    "get_notification_delivery": notification_delivery_snapshot,
    "get_notification_channels": notification_channels_snapshot,
    "get_ssh_access_status": ssh_access_snapshot,
    "get_ssh_sessions": ssh_sessions_snapshot,
    "get_ssh_sign_in_audit": ssh_sign_in_audit_snapshot,
    "get_admin_alert_settings": admin_alert_settings_snapshot,
    "get_audit_summary": audit_snapshot,
    "get_audit_viewer_settings": audit_viewer_snapshot,
    "get_audit_event_types": audit_event_types_snapshot,
    "get_audit_integrity": audit_integrity_snapshot,
    "get_settings_change": settings_change_snapshot,
    "get_sign_in_audit": sign_in_audit_snapshot,
    "get_certificate_pin_audit": certificate_pin_audit_snapshot,
    "get_traffic_summary": traffic_snapshot,
    "get_router_traffic": partial(traffic_snapshot, router=True),
    "get_api_network_status": api_network_snapshot,
    "get_api_listener_status": api_listener_snapshot,
    "get_admin_wan_listener_status": admin_wan_listener_snapshot,
    "get_admin_wan_input_status": admin_wan_input_snapshot,
    "get_admin_wan_access_status": admin_wan_access_snapshot,
    "get_retention_status": retention_snapshot,
    "get_retention_evidence": retention_evidence_snapshot,
    "get_retention_cleanup": retention_cleanup_snapshot,
    "get_pqc_status": pqc_snapshot,
    "get_pq_tls_status": pq_tls_snapshot,
    "get_recovery_status": recovery_snapshot,
    "get_recovery_generation_status": recovery_generation_snapshot,
    "get_household_status": household_snapshot,
    "get_topology_status": topology_snapshot,
    "get_network_map_overview": network_map_overview_snapshot,
    "get_saved_connection_rules": saved_connection_rules_snapshot,
}


async def read_status(
    operation: str,
    language: str,
    *,
    request=None,
    target: str | None = None,
    traffic_hours: int | None = None,
    traffic_class: TrafficClass | None = None,
    calendar_period: str | None = None,
) -> ExecutionResult:
    if operation == "get_dns_protection" and target == "transport":
        return await dns_upstream_encryption_snapshot(language)
    if operation == "get_dns_protection" and target == "rebinding":
        return await dns_rebinding_snapshot(language)
    if operation == "get_ips_drop_history" and target is not None:
        return await ips_drop_history_snapshot(language, period=target)
    if (
        operation in {"get_anomaly_alerts", "get_security_anomaly_alerts"}
        and target is not None
    ):
        return await anomaly_alerts_snapshot(
            language,
            security_only=operation == "get_security_anomaly_alerts",
            severity=target,
        )
    if operation == "get_zone_online_devices" and target is not None:
        return await network_map_online_snapshot(language, by_zone=True, target=target)
    if operation == "get_online_device_list" and target is not None:
        return await network_map_online_devices(language, target=target)
    if operation == "get_zone_configuration":
        return await zone_configuration_snapshot(language, target)
    if operation == "get_config_value":
        return await config_value_snapshot(language, target)
    if operation == "get_issued_certificate_detail":
        return await issued_certificate_detail_snapshot(language, target)
    if operation == "get_tls_fingerprint_entry":
        return await tls_fingerprint_entry_snapshot(language, target)
    if operation == "get_dns_policy_detail":
        return await dns_policy_detail_snapshot(language, target)
    if operation in {"get_dns_policy_assignments", "get_dns_policy_scope_assignments"}:
        return await dns_policy_assignments_snapshot(
            language, target, by_scope=operation == "get_dns_policy_scope_assignments"
        )
    if operation == "get_dns_category_sources" and target is not None:
        return await dns_category_sources_snapshot(language, target)
    if operation == "get_dns_category_detail":
        return await dns_category_detail_snapshot(language, target)
    if operation == "get_dns_category_source_detail":
        return await dns_category_source_detail_snapshot(language, target)
    if operation == "get_dns_subscribed_source_detail":
        return await dns_subscribed_source_detail_snapshot(language, target)
    if operation == "get_dns_named_list_detail":
        return await dns_named_list_detail_snapshot(language, target)
    if operation == "get_dns_custom_domains" and target is not None:
        return await dns_custom_domains_snapshot(language, target)
    if operation == "get_push_test_delivery":
        return await push_test_delivery_snapshot(language, request)
    if operation == "get_wired_port_status":
        return await wired_port_status_snapshot(language, target)
    if operation == "get_maintenance_launch":
        return await maintenance_launch_snapshot(language, target)
    if operation == "get_maintenance_schedule":
        return await maintenance_schedule_snapshot(language, target)
    if operation == "get_zone_matrix":
        return await zone_matrix_snapshot(language, target)
    if operation == "get_wireguard_status" and target == "inbound":
        return await wireguard_server_snapshot(language)
    if operation == "get_wireguard_status" and target == "outbound":
        return await wireguard_snapshot(language, outbound_only=True)
    if operation == "get_security_news":
        return await news_snapshot(language, target, request)
    if operation == "get_client_tls_status":
        return client_tls_snapshot(request, language)
    if operation == "get_client_tls_version":
        return client_tls_version_snapshot(request, language)
    if operation == "get_requester_wifi_link":
        return await requester_wifi_snapshot(request, language)
    if operation == "get_admin_mtls_status":
        return admin_mtls_snapshot(request, language)
    if operation == "get_current_admin_auth":
        return current_admin_auth_snapshot(request, language)
    if operation == "get_client_dns_decision":
        return await client_dns_observation(request, target, language)
    if operation == "get_client_dns_conditional_decision":
        return await client_dns_observation(request, target, language, conditional=True)
    if operation == "get_client_dns_preview":
        return await dns_preview(language, target, request=request)
    if operation == "get_threat_ip_status" and target is not None:
        return await threat_ip_member_snapshot(language, target)
    if operation == "get_threat_ip_sources":
        return await threat_ip_sources_snapshot(language, target)
    if operation == "get_threat_ip_history":
        return await threat_ip_history_snapshot(language, target)
    if operation == "get_port_forwarding_status" and target is not None:
        return await port_forwarding_snapshot(language, target)
    if operation == "get_client_safe_search" and request is not None:
        return await safe_search_snapshot(language, request=request)
    if operation == "get_dns_conditional_status" and target is not None:
        return await dns_conditional_snapshot(language, target)
    if operation == "get_dhcp_pool_status" and target is not None:
        return await dhcp_pool_status(language, target)
    if operation == "get_dhcp_gateway_options" and target is not None:
        return await dhcp_gateway_options(language, target)
    if operation == "get_dhcp_lease_duration" and target is not None:
        return await dhcp_lease_duration(language, target)
    if operation == "get_api_address_policy":
        return await api_address_snapshot(request, target, language)
    if operation == "get_destination_route":
        return await destination_route_snapshot(language, target)
    if operation == "get_bridge_health" and target is not None:
        return await named_bridge_snapshot(language, target)
    if operation == "get_installed_software" and target is not None:
        return await software_inventory_snapshot(language, target)
    if operation == "get_vulnerability_status" and target is not None:
        return await vulnerability_snapshot(language, target)
    if operation == "get_loop_guard_status" and target is not None:
        return await loop_guard_snapshot(language, target)
    if operation == "get_service_diagnostics" and target is not None:
        return await service_diagnostics_snapshot(language, target)
    if operation == "get_gadnet_process_memory" and target is not None:
        return await gadnet_process_memory(language, target)
    if operation == "get_loop_guard_history" and target is not None:
        return await loop_guard_history_snapshot(language, target)
    if operation == "get_api_listener_status":
        return await api_listener_snapshot(language, request)
    if operation == "get_admin_wan_listener_status":
        return await admin_wan_listener_snapshot(language, request)
    if operation == "get_admin_wan_input_status":
        return await admin_wan_input_snapshot(language, request)
    if operation == "get_admin_wan_access_status":
        return await admin_wan_access_snapshot(language, request)
    if operation == "get_frr_peers" and target is not None:
        return await frr_peers_snapshot(language, target)
    if operation == "get_frr_blackhole":
        return await frr_blackhole_snapshot(language, target)
    if operation == "get_policy_rule":
        return await policy_rule_snapshot(language, target)
    if operation == "get_connection_rule_audit":
        return await connection_rule_audit_snapshot(language, target)
    if operation == "get_wifi_country_channels":
        return await wifi_country_channels_snapshot(language, target)
    if operation == "get_bgp_peer_status":
        return await bgp_peer_snapshot(language, target)
    if operation in {"get_ospf_peer_status", "get_bfd_peer_status"}:
        return await ospf_or_bfd_peer_snapshot(
            language, target, ospf=operation == "get_ospf_peer_status"
        )
    if operation == "get_notification_channels" and target is not None:
        return await notification_channels_snapshot(language, target)
    if operation == "get_admin_alert_settings" and target is not None:
        return await admin_alert_settings_snapshot(language, target)
    if operation == "get_roles_status" and target is not None:
        return await role_settings_snapshot(language, target)
    if operation == "get_ai_usage" and (
        target is not None or calendar_period is not None
    ):
        return await ai_usage_snapshot(language, target, period=calendar_period)
    if operation == "get_vpn_client_access" and target is not None:
        return await vpn_client_access_snapshot(language, target)
    if operation == "get_vpn_handshake_status" and target is not None:
        return await vpn_handshake_snapshot(language, target)
    if operation == "get_ssh_access_status" and request is not None:
        return await ssh_access_snapshot(language, request=request)
    if operation == "get_dns_query_counts" and traffic_hours is not None:
        return await dns_query_volume_snapshot(language, hours=traffic_hours)
    if operation == "get_metric_history":
        return await metric_history_snapshot(
            language, target=target, hours=traffic_hours
        )
    if operation in TRAFFIC_SUMMARY_OPERATIONS and (
        traffic_hours is not None or traffic_class is not None
    ):
        return await traffic_snapshot(
            language,
            router=operation == "get_router_traffic",
            hours=traffic_hours or 1,
            traffic_class=traffic_class,
        )
    return await _STATUS_READERS[operation](language)
