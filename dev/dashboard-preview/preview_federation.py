from __future__ import annotations

from typing import Any

_SELF_FP = "a1b2c3d4e5f60718293a4b5c6d7e8f90" * 2
_ANNA_FP = "ab12cd34ef56a7b8c9d0e1f2a3b4c5d6" * 2
_PIOTR_FP = "77e1f09a3c2b4d5e6f708192a3b4c5d6" * 2
_FLEET_FP = "f1ee70000000000000000000000000ab" * 2
_GADNET_FP = "6ad0e70000000000000000000000000c" * 2

_ZONES = [
    {"id": "household", "name": "Household"},
    {"id": "iot", "name": "IoT"},
    {"id": "trusted", "name": "Trusted"},
    {"id": "guest", "name": "Guest"},
]


def _passports() -> list[dict[str, Any]]:
    return [
        {
            "fleet_id": "family",
            "fleet_fingerprint": _FLEET_FP,
            "fleet_name": "Family",
            "official": False,
            "role": "member",
            "serial": "01",
            "not_before": "2026-11-01T00:00:00+00:00",
            "not_after": "2027-05-01T00:00:00+00:00",
            "expired": False,
            "matches_key": True,
        },
        {
            "fleet_id": "gadnet",
            "fleet_fingerprint": _GADNET_FP,
            "fleet_name": "GADNET",
            "official": True,
            "role": "guest",
            "serial": "9f",
            "not_before": "2026-06-01T00:00:00+00:00",
            "not_after": "2026-12-01T00:00:00+00:00",
            "expired": True,
            "matches_key": True,
        },
    ]


def _routers() -> list[dict[str, Any]]:
    return [
        {
            "fingerprint": _ANNA_FP,
            "label": "Anna's router",
            "trusted_at": "2026-12-20T18:04:00+00:00",
            "memberships": [
                {
                    "fleet_id": "family",
                    "fleet_name": "Family",
                    "role": "member",
                    "status": "valid",
                }
            ],
            "offered": [
                {
                    "id": "s1",
                    "name": "NAS",
                    "protocol": "tcp",
                    "port": 445,
                    "target_host": "192.168.10.5",
                    "public_name": None,
                },
                {
                    "id": "s2",
                    "name": "Photos",
                    "protocol": "https",
                    "port": 443,
                    "target_host": "192.168.10.8",
                    "public_name": "photos.home",
                },
            ],
            "allowed_zones": ["household", "trusted"],
            "relay": {"mode": "router"},
            "approved_names": ["media.anna"],
            "pending_names": [],
            "refused_names": {},
            "published_names": {"media.anna": "ab12cd34.media.anna"},
            "received": {
                "number": 3,
                "issued_at": "2026-12-21T09:00:00+00:00",
                "received_at": "2026-12-21T09:05:00+00:00",
                "services": [
                    {
                        "id": "r1",
                        "name": "Jellyfin",
                        "protocol": "https",
                        "port": 8920,
                        "public_name": "media.anna",
                    },
                    {"id": "r2", "name": "Minecraft", "protocol": "udp", "port": 19132},
                ],
                "relay": {"url": "wss://relay.gadnet.pl/remote/v1"},
            },
        },
        {
            "fingerprint": _PIOTR_FP,
            "label": "Piotr (office)",
            "trusted_at": "2026-12-22T10:30:00+00:00",
            "memberships": [],
            "offered": [],
            "allowed_zones": ["trusted"],
            "relay": {"mode": "router"},
            "approved_names": [],
            "pending_names": [],
            "refused_names": {},
            "published_names": {},
            "received": {
                "number": 1,
                "issued_at": "2026-12-22T10:40:00+00:00",
                "received_at": "2026-12-22T10:41:00+00:00",
                "services": [
                    {"id": "p1", "name": "Printer", "protocol": "tcp", "port": 631}
                ],
                "relay": {"url": "wss://relay.gadnet.pl/remote/v1"},
            },
        },
    ]


def federation_status(empty: bool = False) -> dict[str, Any]:
    routers = [] if empty else _routers()
    routes = (
        []
        if empty
        else [
            {
                "partner": _ANNA_FP,
                "partner_label": "Anna's router",
                "service": "r1",
                "name": "Jellyfin",
                "protocol": "https",
                "port": 8920,
                "address": "100.96.0.2",
                "public_name": "ab12cd34.media.anna",
                "listening": True,
            },
            {
                "partner": _ANNA_FP,
                "partner_label": "Anna's router",
                "service": "r2",
                "name": "Minecraft",
                "protocol": "udp",
                "port": 19132,
                "address": "100.96.0.3",
                "public_name": None,
                "listening": False,
            },
            {
                "partner": _PIOTR_FP,
                "partner_label": "Piotr (office)",
                "service": "p1",
                "name": "Printer",
                "protocol": "tcp",
                "port": 631,
                "address": "100.96.0.4",
                "public_name": None,
                "listening": False,
            },
        ]
    )
    return {
        "pq_available": True,
        "algorithms": ["Ed25519 (RFC 8032)", "ML-DSA-65 (FIPS 204)"],
        "clock_trusted": True,
        "confirm_chars": 32,
        "router": {"name": "Home router", "fingerprint": _SELF_FP, "key_error": None},
        "passports": [] if empty else _passports(),
        "fleets": (
            []
            if empty
            else [
                {
                    "fleet_id": "family",
                    "name": "Family",
                    "fingerprint": _FLEET_FP,
                    "official": False,
                    "revocations": {
                        "number": 2,
                        "next_update": "2027-02-01T00:00:00+00:00",
                        "revoked": 0,
                    },
                },
                {
                    "fleet_id": "gadnet",
                    "name": "GADNET",
                    "fingerprint": _GADNET_FP,
                    "official": True,
                    "revocations": None,
                },
            ]
        ),
        "trusted_routers": routers,
        "trusted_integrity": "ok",
        "zones": _ZONES,
        "transport": {
            "gateway": {
                "enabled": True,
                "error": None,
                "routes": routes,
                "skipped": [],
                "errors": (
                    {} if empty else {_PIOTR_FP + ":p1": {"code": "relay_unreachable"}}
                ),
            },
            "router_relay": {
                "stage": "connected",
                "connected": True,
                "last_error": None,
            },
            "partner_relays": {},
            "streams": {"open_streams": 1, "max_streams": 64},
        },
        "name_prefix": _SELF_FP[:8],
        "calls": None,
    }
