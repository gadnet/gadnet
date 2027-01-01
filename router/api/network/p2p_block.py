#!/usr/bin/env python3

from __future__ import annotations

from ..infrastructure.logging.logger_factory import get_module_logger
from .dns_filter.models import _validate_port_specs
from .netfilter import names, nft

_logger = get_module_logger(__name__)


def _parse_ports(csv: str) -> list[str]:
    return _validate_port_specs([p for p in csv.split(",") if p.strip()])


class P2PBlockManager:

    def _cfg(self):
        from ..core.config import get_config

        return get_config().network

    async def apply_p2p_block(self, *, admin_configured: bool = True) -> dict:
        cfg = self._cfg()

        if not admin_configured:
            _logger.info("p2p-block: Stage 1 (no admin) — enforcement skipped")
            return {"applied": False, "reason": "stage1"}

        tcp = _parse_ports(cfg.P2P_BLOCK_TCP_PORTS)
        udp = _parse_ports(cfg.P2P_BLOCK_UDP_PORTS)

        if not cfg.P2P_BLOCK_ENABLED or (not tcp and not udp):
            await self.remove_p2p_block()
            return {"applied": False, "reason": "disabled_or_empty"}

        await self._install_chain_nft(tcp, udp)

        _logger.info(
            "p2p-block: enforcing DROP tcp=%s udp=%s",
            ",".join(tcp) or "-",
            ",".join(udp) or "-",
        )
        return {"applied": True, "reason": "ok", "tcp": tcp, "udp": udp}

    @staticmethod
    def p2p_rules_nft(tcp: list[str], udp: list[str]) -> list[str]:
        from .netfilter.expr import comment, ports

        rules: list[str] = []
        for proto, specs in (("tcp", tcp), ("udp", udp)):
            if not specs:
                continue
            try:
                rules.append(
                    f"{proto} dport {ports(specs)} counter drop "
                    f"{comment(f'gadnet:p2p:{proto}')}"
                )
            except ValueError as e:
                _logger.warning("p2p-block: %s ports %s skipped: %s", proto, specs, e)
        return rules

    async def _install_chain_nft(self, tcp: list[str], udp: list[str]) -> None:
        await nft.replace_chain(names.P2P_BLOCK, self.p2p_rules_nft(tcp, udp))

    async def remove_p2p_block(self) -> bool:
        try:
            await nft.flush_chain(names.P2P_BLOCK)
            return True
        except Exception as e:
            _logger.warning("p2p-block: nft teardown raised: %s", e)
            return False


p2p_block_manager = P2PBlockManager()

__all__ = ["P2PBlockManager", "p2p_block_manager"]
