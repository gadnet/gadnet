from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict

from ...auth.dependencies import (
    rate_limit_dependency,
    require_admin,
    require_monitoring_off_proof,
    verify_csrf_token_state_changing,
)
from ...auth.models import User
from ...core.config import (
    WPAgentConfig,
    _set_system_values,
    resolve_wp_agent_relay_url,
)
from ...core.exceptions import HTTPNotFoundError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ...wp_agent import store as wp_agent_store
from ...wp_agent.listener import start_wp_agent_listener, stop_wp_agent_listener
from ...wp_agent.plugin_host import refresh_plugin_dns, withdraw_all_sessions
from ...wp_agent.stream import close_all_agent_streams, is_agent_connected

_logger = get_module_logger(__name__)

plugins_router = APIRouter(
    prefix="/plugins",
    tags=["Plugins"],
    dependencies=[Depends(require_admin)],
)


class PluginSummary(BaseModel):

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str
    category: str
    icon: str
    tab_id: str
    enabled: bool
    hosts_count: int = 0
    connected_count: int = 0
    open_alerts_count: int = 0
    transport_summary: str = ""


class PluginListResponse(BaseModel):

    model_config = ConfigDict(extra="forbid")

    plugins: list[PluginSummary]


class PluginToggleRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    enabled: bool


class PluginToggleResponse(BaseModel):

    model_config = ConfigDict(extra="forbid")

    success: bool = True
    plugin: PluginSummary


async def _wp_agent_plugin_summary() -> PluginSummary:
    cfg = WPAgentConfig()
    agents = await wp_agent_store.list_agents()
    connected_count = sum(1 for r in agents if is_agent_connected(r.agent_id))
    open_alerts_count = sum(r.open_alert_count for r in agents)
    transports: list[str] = []
    if resolve_wp_agent_relay_url():
        transports.append("relay")
    if cfg.WP_AGENT_DIRECT_ENABLED:
        transports.append(f"direct:{cfg.WP_AGENT_DIRECT_PORT}")
    return PluginSummary(
        id="wp-agent",
        name="WordPress Security Agent",
        description=(
            "Monitor external VPS and local WordPress hosts for file tampering, "
            "release signature failures, database anomalies, and suspicious processes "
            "over mTLS or relay."
        ),
        category="Security",
        icon="shield",
        tab_id="wp-agent",
        enabled=bool(cfg.WP_AGENT_ENABLED),
        hosts_count=len(agents),
        connected_count=connected_count,
        open_alerts_count=open_alerts_count,
        transport_summary=", ".join(transports),
    )


@plugins_router.get(
    "",
    response_model=PluginListResponse,
    responses=ADMIN_RESPONSES,
    summary="List available and enabled router plugins",
)
async def list_plugins() -> PluginListResponse:
    return PluginListResponse(plugins=[await _wp_agent_plugin_summary()])


@plugins_router.put(
    "/{plugin_id}",
    response_model=PluginToggleResponse,
    responses=WRITE_RESPONSES,
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(rate_limit_dependency),
    ],
    summary="Enable or disable a router plugin",
)
async def toggle_plugin(
    plugin_id: str,
    payload: PluginToggleRequest,
    request: Request,
    current_user: User = Depends(require_admin),
) -> PluginToggleResponse:
    if plugin_id != "wp-agent":
        raise HTTPNotFoundError("plugin_not_found")
    if not payload.enabled:
        await require_monitoring_off_proof(request, current_user)

    _set_system_values({"WP_AGENT_ENABLED": "true" if payload.enabled else "false"})

    if payload.enabled:
        await start_wp_agent_listener()
    else:
        await close_all_agent_streams("disabled")
        await stop_wp_agent_listener()
        await withdraw_all_sessions()
    if (payload.enabled and resolve_wp_agent_relay_url()) or not payload.enabled:
        try:
            from ...browser.remote_connector import (
                notify_wp_agent_relay_secrets_changed,
            )

            notify_wp_agent_relay_secrets_changed()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("wp-agent connector wakeup skipped: %s", exc)
    await refresh_plugin_dns()

    schedule_lbu_commit_debounced(reason=f"plugin:{plugin_id}")
    await audit_logger.log_security_event(
        event_type="plugin_state_changed",
        severity="info",
        details={
            "plugin_id": plugin_id,
            "enabled": payload.enabled,
            "actor": current_user.username,
        },
    )
    return PluginToggleResponse(
        success=True,
        plugin=await _wp_agent_plugin_summary(),
    )
