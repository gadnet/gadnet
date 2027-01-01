from __future__ import annotations

import xml.etree.ElementTree as ET
from types import SimpleNamespace

from api.network.cameras.capabilities import choose_substream
from api.network.cameras.discovery import (
    WsDiscoveryMatch,
    _parse_probe_match,
    merge_camera_evidence,
)
from api.network.cameras.models import (
    CameraCapabilities,
    CameraProfile,
    resolve_transports,
)
from api.network.cameras.onvif_client import _parse_profiles

PROBE_MATCH = b"""<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <s:Body><d:ProbeMatches><d:ProbeMatch>
    <a:EndpointReference><a:Address>urn:uuid:abc</a:Address></a:EndpointReference>
    <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
    <d:Scopes>onvif://www.onvif.org/name/Front%20Door onvif://www.onvif.org/hardware/DS-2CD</d:Scopes>
    <d:XAddrs>http://192.168.30.41/onvif/device_service</d:XAddrs>
  </d:ProbeMatch></d:ProbeMatches></s:Body>
</s:Envelope>"""

MEDIA2_PROFILES = """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:tr2="http://www.onvif.org/ver20/media/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema">
 <s:Body><tr2:GetProfilesResponse>
  <tr2:Profiles token="main">
    <tt:Name>mainStream</tt:Name>
    <tr2:Configurations><tr2:VideoEncoder>
      <tt:Encoding>H265</tt:Encoding>
      <tt:Resolution><tt:Width>3840</tt:Width><tt:Height>2160</tt:Height></tt:Resolution>
      <tt:RateControl><tt:FrameRateLimit>20</tt:FrameRateLimit>
      <tt:BitrateLimit>8192</tt:BitrateLimit></tt:RateControl>
    </tr2:VideoEncoder></tr2:Configurations>
  </tr2:Profiles>
  <tr2:Profiles token="sub">
    <tt:Name>subStream</tt:Name>
    <tr2:Configurations><tr2:VideoEncoder>
      <tt:Encoding>H264</tt:Encoding>
      <tt:Resolution><tt:Width>640</tt:Width><tt:Height>480</tt:Height></tt:Resolution>
      <tt:RateControl><tt:FrameRateLimit>15</tt:FrameRateLimit>
      <tt:BitrateLimit>1024</tt:BitrateLimit></tt:RateControl>
    </tr2:VideoEncoder></tr2:Configurations>
  </tr2:Profiles>
 </tr2:GetProfilesResponse></s:Body>
</s:Envelope>"""


def test_probe_match_yields_service_url_and_scopes():
    match = _parse_probe_match(PROBE_MATCH, "192.168.30.41")
    assert match is not None
    assert match.xaddrs == ["http://192.168.30.41/onvif/device_service"]
    assert match.is_video_transmitter is True
    assert match.name == "Front Door"
    assert match.hardware == "DS-2CD"


def test_malformed_probe_reply_costs_one_candidate_not_the_sweep():
    assert _parse_probe_match(b"<not xml", "192.168.30.9") is None
    assert _parse_probe_match(b"<s:Envelope/>", "192.168.30.9") is None


def test_recorder_answering_only_as_device_is_not_a_video_transmitter():
    reply = PROBE_MATCH.replace(
        b"<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>",
        b"<d:Types>tds:Device</d:Types>",
    )
    match = _parse_probe_match(reply, "192.168.20.5")
    assert match is not None
    assert match.is_video_transmitter is False


def _assignment(mac: str, ip: str | None, name: str = ""):
    return SimpleNamespace(device_mac=mac, current_ip=ip, device_name=name)


def test_ws_discovery_is_the_strongest_evidence():
    match = _parse_probe_match(PROBE_MATCH, "192.168.30.41")
    cameras = merge_camera_evidence(
        assignments=[_assignment("aa:bb:cc:dd:ee:01", "192.168.30.41")],
        ws_matches=[match],
    )
    assert len(cameras) == 1
    assert "ws_discovery" in cameras[0].evidence
    assert cameras[0].confidence == 0.95
    assert cameras[0].onvif_service_url.endswith("/onvif/device_service")
    assert cameras[0].name == "Front Door"
    assert cameras[0].vendor == ""
    assert cameras[0].model == "DS-2CD"


def test_shared_device_identity_is_not_mislabeled_as_dhcp_fingerprint():
    cameras = merge_camera_evidence(
        assignments=[_assignment("AA:BB:CC:DD:EE:02", "192.168.30.42")],
        ws_matches=[],
        device_types={"aa:bb:cc:dd:ee:02": "camera"},
        device_type_sources={"aa:bb:cc:dd:ee:02": "custom"},
    )
    assert cameras[0].evidence == ["device_identity"]


def test_dhcp_fingerprint_alone_is_enough_to_be_a_candidate():
    cameras = merge_camera_evidence(
        assignments=[_assignment("aa:bb:cc:dd:ee:02", "192.168.30.42")],
        ws_matches=[],
        device_types={"aa:bb:cc:dd:ee:02": "camera"},
    )
    assert len(cameras) == 1
    assert cameras[0].evidence == ["dhcp_fingerprint"]


def test_a_device_with_no_evidence_is_not_listed():
    cameras = merge_camera_evidence(
        assignments=[_assignment("aa:bb:cc:dd:ee:03", "192.168.10.10")],
        ws_matches=[],
    )
    assert cameras == []


def test_devices_without_a_mac_are_dropped():
    cameras = merge_camera_evidence(
        assignments=[_assignment("", "192.168.30.44")],
        ws_matches=[],
        device_types={"": "camera"},
    )
    assert cameras == []


def test_rtsp_port_evidence_is_recorded():
    cameras = merge_camera_evidence(
        assignments=[_assignment("aa:bb:cc:dd:ee:05", "192.168.30.45")],
        ws_matches=[],
        nmap_ports={"192.168.30.45": [80, 554, 8554]},
    )
    assert cameras[0].open_ports == [554, 8554]
    assert cameras[0].confidence == 0.70


def test_candidates_sort_strongest_first():
    strong = _parse_probe_match(PROBE_MATCH, "192.168.30.41")
    cameras = merge_camera_evidence(
        assignments=[
            _assignment("aa:bb:cc:dd:ee:09", "192.168.30.49"),
            _assignment("aa:bb:cc:dd:ee:01", "192.168.30.41"),
        ],
        ws_matches=[strong],
        nmap_ports={"192.168.30.49": [554]},
    )
    assert [c.mac for c in cameras] == ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:09"]


def test_media2_profiles_report_h265():
    profiles = _parse_profiles(ET.fromstring(MEDIA2_PROFILES))
    assert [p.token for p in profiles] == ["main", "sub"]
    assert profiles[0].encoding == "H265"
    assert profiles[0].width == 3840
    assert profiles[1].encoding == "H264"
    assert profiles[1].fps == 15
    assert profiles[1].bitrate_kbps == 1024


def test_substream_chooser_takes_the_smallest_stated_resolution():
    profiles = _parse_profiles(ET.fromstring(MEDIA2_PROFILES))
    chosen = choose_substream(profiles)
    assert chosen is not None
    assert chosen.token == "sub"


def test_profiles_without_a_resolution_sort_last_not_first():
    profiles = [
        CameraProfile(token="unknown", encoding="H264"),
        CameraProfile(token="sub", encoding="H264", width=640, height=480),
    ]
    assert choose_substream(profiles).token == "sub"


def test_all_unsized_profiles_fall_back_to_the_last_entry():
    profiles = [
        CameraProfile(token="main", encoding="H265"),
        CameraProfile(token="sub", encoding="H264"),
    ]
    assert choose_substream(profiles).token == "sub"


def test_no_profiles_means_no_substream():
    assert choose_substream([]) is None


def test_verified_snapshot_gives_a_grid_tile_and_a_burst_fallback():
    caps = CameraCapabilities(
        snapshot_uri="http://cam/snap.jpg",
        snapshot_verified=True,
        mjpeg="absent",
    )
    assert resolve_transports(caps) == ("snapshot", "snapshot_burst")


def test_active_mjpeg_still_prefers_snapshots_for_the_grid():
    caps = CameraCapabilities(
        snapshot_uri="http://cam/snap.jpg",
        snapshot_verified=True,
        mjpeg="active",
        mjpeg_uri="http://cam/mjpg",
    )
    assert resolve_transports(caps) == ("snapshot", "mjpeg")


def test_mjpeg_without_a_snapshot_is_live_only():
    caps = CameraCapabilities(mjpeg="active", mjpeg_uri="http://cam/mjpg")
    assert resolve_transports(caps) == ("none", "mjpeg")


def test_an_unverified_snapshot_is_not_a_transport():
    caps = CameraCapabilities(
        snapshot_uri="http://cam/snap.jpg",
        snapshot_verified=False,
        mjpeg="absent",
    )
    assert resolve_transports(caps) == ("none", "none")


def test_supported_not_enabled_is_not_treated_as_available():
    caps = CameraCapabilities(
        mjpeg="supported_not_enabled", encodings_supported=["JPEG"]
    )
    assert resolve_transports(caps) == ("none", "none")


def test_h265_only_camera_still_gets_a_grid_tile():
    caps = CameraCapabilities(
        profiles=[
            CameraProfile(token="main", encoding="H265", width=3840, height=2160)
        ],
        snapshot_uri="http://cam/snap.jpg",
        snapshot_verified=True,
        mjpeg="absent",
    )
    grid, live = resolve_transports(caps)
    assert grid == "snapshot"
    assert live == "snapshot_burst"
