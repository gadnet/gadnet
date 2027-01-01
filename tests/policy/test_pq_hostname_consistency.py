import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DHCP_DNS = REPO / "router/system/first-boot/lib/network/dhcp-dns.sh"
ROUTING = REPO / "router/api/infrastructure/middleware/domain_routing.py"

PQ_HOST = "admin-pq.gadnet"


def test_system_conf_declares_the_single_pq_hostname() -> None:
    conf = (REPO / "config/system.conf").read_text(encoding="utf-8")
    assert f'CA_PQ_SERVER_HOSTNAME="{PQ_HOST}"' in conf


def test_pq_hostname_is_trusted_and_allowed() -> None:
    from api.core.config import SecurityConfig
    from api.infrastructure.middleware.domain_routing import _build_allowed_hosts

    assert PQ_HOST in SecurityConfig().TRUSTED_HOSTS
    assert PQ_HOST in _build_allowed_hosts()


@pytest.mark.parametrize("host", ["pki.gadnet", "pki.gadnet.local"])
def test_pki_hostnames_are_trusted_and_allowed(host: str) -> None:
    from api.core.config import SecurityConfig
    from api.infrastructure.middleware.domain_routing import _build_allowed_hosts

    assert host in SecurityConfig().TRUSTED_HOSTS
    assert host in _build_allowed_hosts()


def test_routing_branch_matches_the_pq_prefix() -> None:
    src = ROUTING.read_text(encoding="utf-8")
    assert 'startswith(("admin.", "admin-pq."))' in src
    assert PQ_HOST.startswith(("admin.", "admin-pq."))
    assert not PQ_HOST.startswith("admin.")


def test_dnsmasq_publishes_exactly_the_names_we_serve() -> None:
    published = set(
        re.findall(
            r"^address=/(admin-pq\.[^/]+)/",
            DHCP_DNS.read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    )
    assert published == {"admin-pq.${BASE_NAME}"}, (
        "dnsmasq must publish the PQ hostname in exactly one form "
        f"(CA_PQ_SERVER_HOSTNAME); found: {sorted(published)}"
    )


def test_pq_listener_ships_disabled() -> None:
    conf = (REPO / "config/system.conf").read_text(encoding="utf-8")
    assert 'PQ_LISTENER_ENABLED="false"' in conf
