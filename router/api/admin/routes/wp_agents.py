from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Response, status
from fastapi.responses import JSONResponse

from ...auth.dependencies import (
    rate_limit_dependency,
    require_admin,
    require_monitoring_off_proof,
    verify_csrf_token_state_changing,
)
from ...auth.models import User
from ...core.config import (
    WP_AGENT_FORBIDDEN_ZONES,
    WPAgentConfig,
    _set_system_values,
    resolve_wp_agent_relay_url,
    wp_agent_port_error,
)
from ...core.exceptions import (
    HTTPBadRequestError,
    HTTPConflictError,
    HTTPNotFoundError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ...wp_agent import owasp, service, store, vulnerabilities
from ...wp_agent.errors import (
    WPAgentConfigError,
    WPAgentConflictError,
    WPAgentForbiddenError,
    WPAgentNotFoundError,
    WPAgentValidationError,
)
from ...wp_agent.host_settings import default_settings, settings_of
from ...wp_agent.ingest import request_vulnerability_check
from ...wp_agent.listener import (
    get_wp_agent_listener_state,
    start_wp_agent_listener,
)
from ...wp_agent.models import (
    AckAlertResponse,
    AckAlertsRequest,
    AckAlertsResponse,
    AgentAlertItem,
    AgentAlertsResponse,
    AgentListResponse,
    AgentSummaryResponse,
    AlertDiffResponse,
    ApproveBaselineRequest,
    ApproveBaselineResponse,
    CreateAgentRequest,
    DeleteAgentResponse,
    EnrollBundleResponse,
    OwaspResponse,
    RevokeAgentResponse,
    SiteInfoResponse,
    SoftwareResponse,
    UpdateAgentRequest,
    UpdateWPAgentSettingsRequest,
    WPAgentRecord,
    WPAgentSettingsResponse,
    WPZoneOption,
)
from ...wp_agent.plugin_host import forget_host_label
from ...wp_agent.site_info import inspect_site
from ...wp_agent.site_watch import last_site_check
from ...wp_agent.stream import is_agent_connected
from ...wp_agent.vulnerabilities import newer_agent

_logger = get_module_logger(__name__)

wp_agents_router = APIRouter(
    prefix="/wp-agents",
    tags=["WordPress Agents"],
    dependencies=[Depends(require_admin)],
)


def _to_summary(record: WPAgentRecord) -> AgentSummaryResponse:
    site_checked_at, site_check_state = last_site_check(record.agent_id)
    return AgentSummaryResponse(
        agent_id=record.agent_id,
        label=record.label,
        site_url=record.site_url,
        transport_mode=record.transport_mode,
        status=record.status,
        heartbeat_timeout_s=record.heartbeat_timeout_s,
        cert_serial=record.cert_serial,
        cert_not_after=record.cert_not_after,
        created_at=record.created_at,
        last_seen_at=record.last_seen_at,
        hostname=record.hostname,
        ip_addresses=record.ip_addresses,
        agent_version=record.agent_version,
        newer_agent=newer_agent(record.agent_version),
        wp_version=record.wp_version,
        wp_locale=record.wp_locale,
        php_version=record.php_version,
        web_server=record.web_server,
        release_ok=record.release_ok,
        release_checked_at=record.release_checked_at,
        site_checked_at=site_checked_at,
        site_check_state=site_check_state,
        manifest_id=record.manifest_id,
        pinned_baseline_hash=record.pinned_baseline_hash,
        latest_baseline_hash=record.latest_baseline_hash,
        baseline_signed=record.baseline_signed,
        release_diff_count=len(record.last_release_diffs),
        open_alert_count=record.open_alert_count,
        vulnerable_count=record.vulnerable_count,
        connected=is_agent_connected(record.agent_id),
        tunnel_enabled=bool(record.tunnel_enabled),
        settings=settings_of(record),
        sensors=record.sensors,
        revoked_at=record.revoked_at,
        ca_revocation_failed=record.ca_revocation_failed,
    )


@wp_agents_router.get(
    "",
    response_model=AgentListResponse,
    responses=ADMIN_RESPONSES,
    summary="List enrolled WordPress Security Agents",
)
async def list_wp_agents() -> AgentListResponse:
    cfg = WPAgentConfig()
    agents = await store.list_agents()
    return AgentListResponse(
        enabled=cfg.WP_AGENT_ENABLED,
        direct_enabled=cfg.WP_AGENT_DIRECT_ENABLED,
        direct_port=cfg.WP_AGENT_DIRECT_PORT,
        relay_configured=bool(resolve_wp_agent_relay_url()),
        agents=[_to_summary(r) for r in agents],
    )


@wp_agents_router.post(
    "/enroll-tokens",
    response_model=EnrollBundleResponse,
    status_code=status.HTTP_201_CREATED,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Create a one-time enrollment bundle for a WordPress host agent",
)
async def create_wp_agent_enrollment(
    payload: CreateAgentRequest,
    current_user: User = Depends(require_admin),
) -> Response:
    try:
        bundle = await service.create_agent_enrollment(
            payload, actor=current_user.username
        )
    except WPAgentConfigError as exc:
        raise HTTPServiceUnavailableError(str(exc)) from exc
    except WPAgentValidationError as exc:
        raise HTTPBadRequestError(str(exc)) from exc
    return JSONResponse(
        bundle.model_dump(),
        status_code=status.HTTP_201_CREATED,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _available_wp_agent_zones() -> list[WPZoneOption]:
    try:
        from ...network.zones import zone_manager

        zones_map = getattr(zone_manager, "zones", {}) or {}
        seen: set[str] = set()
        out: list[WPZoneOption] = []
        for zid, z in zones_map.items():
            zid_str = str(zid).strip().lower()
            if not zid_str or zid_str in WP_AGENT_FORBIDDEN_ZONES or zid_str in seen:
                continue
            seen.add(zid_str)
            z_type = getattr(getattr(z, "zone_type", None), "value", "custom")
            z_name = str(getattr(z, "zone_name", zid_str))
            out.append(
                WPZoneOption(zone_id=zid_str, zone_name=z_name, zone_type=str(z_type))
            )
        if out:
            return sorted(out, key=lambda item: (item.zone_name.lower(), item.zone_id))
    except Exception:  # noqa: BLE001
        pass
    return [
        WPZoneOption(zone_id="trusted", zone_name="Trusted", zone_type="trusted"),
        WPZoneOption(zone_id="iot", zone_name="IoT", zone_type="iot"),
        WPZoneOption(zone_id="guest", zone_name="Guest", zone_type="guest"),
        WPZoneOption(zone_id="dmz", zone_name="DMZ", zone_type="dmz"),
    ]


def _build_wp_agent_settings() -> WPAgentSettingsResponse:
    cfg = WPAgentConfig()
    listener = get_wp_agent_listener_state()
    return WPAgentSettingsResponse(
        enabled=bool(cfg.WP_AGENT_ENABLED),
        relay_url=cfg.WP_AGENT_RELAY_URL,
        effective_relay_url=resolve_wp_agent_relay_url(),
        direct_enabled=bool(cfg.WP_AGENT_DIRECT_ENABLED),
        direct_port=cfg.WP_AGENT_DIRECT_PORT,
        available_zones=_available_wp_agent_zones(),
        enroll_token_ttl_seconds=cfg.WP_AGENT_ENROLL_TOKEN_TTL_SECONDS,
        default_heartbeat_timeout_seconds=cfg.WP_AGENT_DEFAULT_HEARTBEAT_TIMEOUT_SECONDS,
        host_defaults=default_settings(),
        direct_listener_running=bool(listener.get("running")),
        direct_listener_error=listener.get("last_error"),
    )


@wp_agents_router.get(
    "/config",
    response_model=WPAgentSettingsResponse,
    responses=ADMIN_RESPONSES,
    summary="Read WordPress Security Agent configuration",
)
async def get_wp_agent_config() -> WPAgentSettingsResponse:
    return _build_wp_agent_settings()


@wp_agents_router.put(
    "/config",
    response_model=WPAgentSettingsResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Update WordPress Security Agent configuration",
)
async def update_wp_agent_config(
    payload: UpdateWPAgentSettingsRequest,
    current_user: User = Depends(require_admin),
) -> WPAgentSettingsResponse:
    if payload.direct_port is not None:
        port_problem = wp_agent_port_error(payload.direct_port)
        if port_problem:
            raise HTTPValidationError(f"direct_port: {port_problem}")
    updates: dict[str, str] = {}
    if payload.relay_url is not None:
        updates["WP_AGENT_RELAY_URL"] = payload.relay_url
    if payload.direct_enabled is not None:
        updates["WP_AGENT_DIRECT_ENABLED"] = (
            "true" if payload.direct_enabled else "false"
        )
    if payload.direct_port is not None:
        updates["WP_AGENT_DIRECT_PORT"] = str(payload.direct_port)

    if updates:
        _set_system_values(updates)
        await start_wp_agent_listener()
        if WPAgentConfig().WP_AGENT_ENABLED and resolve_wp_agent_relay_url():
            try:
                from ...browser.remote_connector import (
                    notify_wp_agent_relay_secrets_changed,
                )

                notify_wp_agent_relay_secrets_changed()
            except Exception as exc:  # noqa: BLE001
                _logger.debug("wp-agent connector wakeup skipped: %s", exc)
        schedule_lbu_commit_debounced(reason="wp-agent:config")
        await audit_logger.log_security_event(
            event_type="wp_agent_config_updated",
            severity="info",
            details={"keys": sorted(updates), "actor": current_user.username},
        )

    return _build_wp_agent_settings()


@wp_agents_router.put(
    "/{agent_id}/settings",
    response_model=AgentSummaryResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Change the settings of one WordPress host",
)
async def update_wp_agent_settings(
    agent_id: str,
    payload: UpdateAgentRequest,
    current_user: User = Depends(require_admin),
) -> AgentSummaryResponse:
    try:
        rec, changed = await service.update_agent_settings(
            agent_id, payload, actor=current_user.username
        )
    except WPAgentNotFoundError as exc:
        raise HTTPNotFoundError("agent_not_found") from exc
    except (WPAgentValidationError, WPAgentForbiddenError) as exc:
        raise HTTPBadRequestError(str(exc)) from exc
    if "vuln_check_enabled" in changed:
        request_vulnerability_check()
    return _to_summary(rec)


@wp_agents_router.get(
    "/{agent_id}/alerts",
    response_model=AgentAlertsResponse,
    responses=ADMIN_RESPONSES,
    summary="List recent alerts for one WordPress Security Agent",
)
async def get_wp_agent_alerts(
    agent_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=5000),
) -> AgentAlertsResponse:
    rec = await store.get_agent(agent_id)
    if rec is None:
        raise HTTPNotFoundError("agent_not_found")
    total, alerts = await store.list_alerts(agent_id, limit=limit, offset=offset)
    items = [
        AgentAlertItem(**a.model_dump(exclude={"diff"}), has_diff=a.diff is not None)
        for a in alerts
    ]
    return AgentAlertsResponse(agent_id=agent_id, total=total, alerts=items)


@wp_agents_router.get(
    "/{agent_id}/alerts/{event_id}/diff",
    response_model=AlertDiffResponse,
    responses=ADMIN_RESPONSES,
    summary="Show the changed lines of one WordPress Security Agent file alert",
)
async def get_wp_agent_alert_diff(agent_id: str, event_id: str) -> AlertDiffResponse:
    alert = await store.get_alert(agent_id, event_id)
    if alert is None or alert.diff is None:
        raise HTTPNotFoundError("alert_diff_not_found")
    return AlertDiffResponse(event_id=event_id, path=alert.path, diff=alert.diff)


@wp_agents_router.get(
    "/{agent_id}/site",
    response_model=SiteInfoResponse,
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Resolve a monitored site and read its HTTPS certificate",
)
async def get_wp_agent_site(agent_id: str) -> SiteInfoResponse:
    rec = await store.get_agent(agent_id)
    if rec is None:
        raise HTTPNotFoundError("agent_not_found")
    return await inspect_site(
        rec.site_url, allow_private=rec.transport_mode == "direct"
    )


@wp_agents_router.get(
    "/{agent_id}/software",
    response_model=SoftwareResponse,
    responses=ADMIN_RESPONSES,
    summary="List plugins and themes of one host with their known vulnerabilities",
)
async def get_wp_agent_software(agent_id: str) -> SoftwareResponse:
    if await store.get_agent(agent_id) is None:
        raise HTTPNotFoundError("agent_not_found")
    return await vulnerabilities.software_report(agent_id)


@wp_agents_router.get(
    "/{agent_id}/owasp",
    response_model=OwaspResponse,
    responses=ADMIN_RESPONSES,
    summary="Sort what is known about one host by the OWASP Top 10",
)
async def get_wp_agent_owasp(agent_id: str) -> OwaspResponse:
    record = await store.get_agent(agent_id)
    if record is None:
        raise HTTPNotFoundError("agent_not_found")
    return await owasp.owasp_report(record)


@wp_agents_router.post(
    "/{agent_id}/alerts/{event_id}/ack",
    response_model=AckAlertResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Acknowledge one WordPress Security Agent alert",
)
async def ack_wp_agent_alert(
    agent_id: str,
    event_id: str,
    current_user: User = Depends(require_admin),
) -> AckAlertResponse:
    try:
        await service.acknowledge_alert(agent_id, event_id, current_user.username)
    except WPAgentNotFoundError as exc:
        raise HTTPNotFoundError(str(exc)) from exc
    return AckAlertResponse(success=True, event_id=event_id)


@wp_agents_router.post(
    "/{agent_id}/alerts/ack",
    response_model=AckAlertsResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Acknowledge several WordPress Security Agent alerts at once",
)
async def ack_wp_agent_alerts(
    agent_id: str,
    payload: AckAlertsRequest,
    current_user: User = Depends(require_admin),
) -> AckAlertsResponse:
    try:
        count = await service.acknowledge_alerts(
            agent_id, set(payload.event_ids), current_user.username
        )
    except WPAgentNotFoundError as exc:
        raise HTTPNotFoundError(str(exc)) from exc
    return AckAlertsResponse(acknowledged=count)


@wp_agents_router.post(
    "/{agent_id}/approve-baseline",
    response_model=ApproveBaselineResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Approve and pin the baseline hash the admin was shown",
)
async def approve_wp_agent_baseline(
    agent_id: str,
    payload: ApproveBaselineRequest,
    current_user: User = Depends(require_admin),
) -> ApproveBaselineResponse:
    try:
        rec = await service.approve_agent_baseline(
            agent_id, payload.baseline_hash, actor=current_user.username
        )
    except WPAgentNotFoundError as exc:
        raise HTTPNotFoundError("agent_not_found") from exc
    except WPAgentConflictError as exc:
        raise HTTPConflictError(str(exc)) from exc
    except (WPAgentValidationError, WPAgentForbiddenError) as exc:
        raise HTTPBadRequestError(str(exc)) from exc
    return ApproveBaselineResponse(
        success=True,
        agent_id=rec.agent_id,
        pinned_baseline_hash=rec.pinned_baseline_hash,
    )


@wp_agents_router.post(
    "/{agent_id}/revoke",
    response_model=RevokeAgentResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Revoke a WordPress Security Agent and close its active stream",
)
async def revoke_wp_agent(
    agent_id: str,
    current_user: User = Depends(require_monitoring_off_proof),
) -> RevokeAgentResponse:
    try:
        rec = await service.revoke_agent(agent_id, actor=current_user.username)
    except WPAgentNotFoundError as exc:
        raise HTTPNotFoundError("agent_not_found") from exc
    return RevokeAgentResponse(
        success=True,
        agent_id=rec.agent_id,
        status=rec.status,
        ca_revocation_failed=rec.ca_revocation_failed,
    )


@wp_agents_router.delete(
    "/{agent_id}",
    response_model=DeleteAgentResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Delete a revoked or pending WordPress Security Agent",
)
async def delete_wp_agent(
    agent_id: str,
    current_user: User = Depends(require_admin),
) -> DeleteAgentResponse:
    try:
        await service.delete_agent(agent_id, actor=current_user.username)
    except WPAgentNotFoundError as exc:
        raise HTTPNotFoundError("agent_not_found") from exc
    except WPAgentValidationError as exc:
        raise HTTPBadRequestError(str(exc)) from exc
    await forget_host_label(agent_id)
    return DeleteAgentResponse(success=True, agent_id=agent_id)
