#!/usr/bin/env python3

import pytest

class TestTLSFingerprintModels:

    def test_entry_creation_valid(self):
        from api.network.tls_fingerprint.models import (
            FingerprintAction,
            FingerprintType,
            TLSFingerprintEntry,
        )

        entry = TLSFingerprintEntry(
            hash_value="e7d705a3286e19ea42f587b344ee6865",
            fingerprint_type=FingerprintType.JA3,
            action=FingerprintAction.BLOCK,
            label="Cobalt Strike",
        )
        assert entry.hash_value == "e7d705a3286e19ea42f587b344ee6865"
        assert entry.fingerprint_type == FingerprintType.JA3
        assert entry.action == FingerprintAction.BLOCK
        assert entry.label == "Cobalt Strike"
        assert entry.entry_id
        assert entry.hit_count == 0

    def test_entry_hash_validation_empty(self):
        from api.network.tls_fingerprint.models import TLSFingerprintEntry

        with pytest.raises(ValueError, match="empty"):
            TLSFingerprintEntry(hash_value="")

    def test_entry_hash_validation_non_hex(self):
        from api.network.tls_fingerprint.models import TLSFingerprintEntry

        with pytest.raises(ValueError, match="hexadecimal"):
            TLSFingerprintEntry(hash_value="not_a_hex_string!!")

    def test_entry_hash_validation_too_short(self):
        from api.network.tls_fingerprint.models import TLSFingerprintEntry

        with pytest.raises(ValueError, match="between 8 and 128"):
            TLSFingerprintEntry(hash_value="abcd")

    def test_entry_hash_normalized_to_lowercase(self):
        from api.network.tls_fingerprint.models import TLSFingerprintEntry

        entry = TLSFingerprintEntry(hash_value="E7D705A3286E19EA42F587B344EE6865")
        assert entry.hash_value == "e7d705a3286e19ea42f587b344ee6865"

    def test_entry_create_model(self):
        from api.network.tls_fingerprint.models import (
            FingerprintAction,
            TLSFingerprintEntryCreate,
        )

        create = TLSFingerprintEntryCreate(
            hash_value="e7d705a3286e19ea42f587b344ee6865",
            action=FingerprintAction.BLOCK,
            label="Test",
        )
        assert create.hash_value == "e7d705a3286e19ea42f587b344ee6865"

    def test_bulk_create_model(self):
        from api.network.tls_fingerprint.models import TLSFingerprintBulkCreate

        bulk = TLSFingerprintBulkCreate(
            hash_values=[
                "e7d705a3286e19ea42f587b344ee6865",
                "a0e9f5d64349fb13191bc781f81f42e1",
            ],
            label="Known C2",
        )
        assert len(bulk.hash_values) == 2

    def test_feed_creation_valid(self):
        from api.network.tls_fingerprint.models import (
            FeedFormat,
            TLSFingerprintFeed,
        )

        feed = TLSFingerprintFeed(
            name="Abuse.ch JA3 Feed",
            url="https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
            format=FeedFormat.CSV,
        )
        assert feed.name == "Abuse.ch JA3 Feed"
        assert feed.feed_id
        assert feed.refresh_interval_minutes == 1440

    def test_feed_url_validation(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        with pytest.raises(ValueError, match="http"):
            TLSFingerprintFeed(
                name="Bad Feed",
                url="ftp://invalid.com/feed",
            )

    def test_feed_name_validation_empty(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        with pytest.raises(ValueError, match="empty"):
            TLSFingerprintFeed(name="", url="https://example.com")

    def test_zone_policy_defaults(self):
        from api.network.tls_fingerprint.models import (
            EnforcementMode,
            ZoneTLSFingerprintPolicy,
        )

        policy = ZoneTLSFingerprintPolicy(zone_id="lan")
        assert policy.enabled is False
        assert policy.enforcement_mode == EnforcementMode.LOG_ONLY
        assert policy.log_blocked_only is False

    def test_observed_fingerprint(self):
        from api.network.tls_fingerprint.models import (
            FingerprintType,
            ObservedFingerprint,
        )

        observed = ObservedFingerprint(
            hash_value="e7d705a3286e19ea42f587b344ee6865",
            fingerprint_type=FingerprintType.JA3,
            source_ip="192.168.1.100",
            destination_ip="93.184.216.34",
            destination_port=443,
            server_name="example.com",
        )
        assert observed.hit_count == 1
        assert observed.source_ip == "192.168.1.100"

    def test_statistics_model(self):
        from api.network.tls_fingerprint.models import (
            CaptureStatus,
            TLSFingerprintStatistics,
        )

        stats = TLSFingerprintStatistics()
        assert stats.total_entries == 0
        assert stats.capture_status == CaptureStatus.STOPPED

    def test_capture_config_defaults(self):
        from api.network.tls_fingerprint.models import CaptureConfig

        config = CaptureConfig()
        assert config.interfaces == []
        assert config.max_rate == 50
        assert config.buffer_size == 100

    def test_fingerprint_action_enum(self):
        from api.network.tls_fingerprint.models import FingerprintAction

        assert FingerprintAction.BLOCK.value == "block"
        assert FingerprintAction.ALLOW.value == "allow"
        assert FingerprintAction.LOG.value == "log"

    def test_entry_update_model_partial(self):
        from api.network.tls_fingerprint.models import (
            FingerprintAction,
            TLSFingerprintEntryUpdate,
        )

        update = TLSFingerprintEntryUpdate(action=FingerprintAction.ALLOW)
        data = update.model_dump(exclude_unset=True)
        assert "action" in data
        assert "label" not in data

    def test_ja4_entry_valid(self):
        from api.network.tls_fingerprint.models import (
            FingerprintType,
            TLSFingerprintEntry,
        )

        entry = TLSFingerprintEntry(
            hash_value="t13d1516h2_8daaf6152771_e5627efa2ab1",
            fingerprint_type=FingerprintType.JA4,
            label="Known C2",
        )
        assert entry.hash_value == "t13d1516h2_8daaf6152771_e5627efa2ab1"

    def test_ja4_entry_uppercase_normalized(self):
        from api.network.tls_fingerprint.models import (
            FingerprintType,
            TLSFingerprintEntry,
        )

        entry = TLSFingerprintEntry(
            hash_value="T13D1516H2_8DAAF6152771_E5627EFA2AB1",
            fingerprint_type=FingerprintType.JA4,
        )
        assert entry.hash_value == "t13d1516h2_8daaf6152771_e5627efa2ab1"

    def test_ja4_entry_invalid_format_rejected(self):
        from api.network.tls_fingerprint.models import (
            FingerprintType,
            TLSFingerprintEntry,
        )

        with pytest.raises(ValueError, match="JA4"):
            TLSFingerprintEntry(
                hash_value="not_a_ja4_hash",
                fingerprint_type=FingerprintType.JA4,
            )

    def test_ja4_hash_with_hex_only_rejected_for_ja4_type(self):
        from api.network.tls_fingerprint.models import (
            FingerprintType,
            TLSFingerprintEntry,
        )

        with pytest.raises(ValueError, match="JA4"):
            TLSFingerprintEntry(
                hash_value="e7d705a3286e19ea42f587b344ee6865",
                fingerprint_type=FingerprintType.JA4,
            )

    def test_ja4_create_model_valid(self):
        from api.network.tls_fingerprint.models import (
            FingerprintType,
            TLSFingerprintEntryCreate,
        )

        create = TLSFingerprintEntryCreate(
            hash_value="t13d1516h2_8daaf6152771_e5627efa2ab1",
            fingerprint_type=FingerprintType.JA4,
        )
        assert create.hash_value == "t13d1516h2_8daaf6152771_e5627efa2ab1"

    def test_ja4_create_model_invalid_rejected(self):
        from api.network.tls_fingerprint.models import (
            FingerprintType,
            TLSFingerprintEntryCreate,
        )

        with pytest.raises(ValueError, match="JA4"):
            TLSFingerprintEntryCreate(
                hash_value="invalid_ja4",
                fingerprint_type=FingerprintType.JA4,
            )

    def test_ja3_still_rejects_underscores(self):
        from api.network.tls_fingerprint.models import TLSFingerprintEntry

        with pytest.raises(ValueError, match="hexadecimal"):
            TLSFingerprintEntry(
                hash_value="t13d1516h2_8daaf6152771_e5627efa2ab1",
            )


class TestJA3Computation:

    def _build_client_hello(
        self,
        version=0x0303,
        ciphers=None,
        extensions=None,
        elliptic_curves=None,
        ec_point_formats=None,
    ):
        import struct

        if ciphers is None:
            ciphers = [0x1301, 0x1302, 0x1303, 0xC02C, 0xC02B]
        if extensions is None:
            extensions = []
        if elliptic_curves is None:
            elliptic_curves = [0x001D, 0x0017, 0x0018]
        if ec_point_formats is None:
            ec_point_formats = [0x00]

        body = b""
        body += struct.pack("!H", version)
        body += b"\x00" * 32
        body += b"\x00"

        cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
        body += struct.pack("!H", len(cipher_bytes))
        body += cipher_bytes

        body += b"\x01\x00"

        ext_bytes = b""

        if elliptic_curves:
            ec_data = b"".join(struct.pack("!H", c) for c in elliptic_curves)
            ec_ext = struct.pack("!H", len(ec_data)) + ec_data
            ext_bytes += struct.pack("!HH", 0x000A, len(ec_ext)) + ec_ext

        if ec_point_formats:
            fmt_data = bytes(ec_point_formats)
            fmt_ext = bytes([len(fmt_data)]) + fmt_data
            ext_bytes += struct.pack("!HH", 0x000B, len(fmt_ext)) + fmt_ext

        for ext_type in extensions:
            ext_bytes += struct.pack("!HH", ext_type, 0)

        body += struct.pack("!H", len(ext_bytes))
        body += ext_bytes

        handshake = b"\x01"
        handshake += struct.pack("!I", len(body))[1:]
        handshake += body

        record = b"\x16"
        record += struct.pack("!H", 0x0301)
        record += struct.pack("!H", len(handshake))
        record += handshake

        return record

    def test_ja3_basic_computation(self):
        from api.network.tls_fingerprint.ja3 import compute_ja3, compute_ja3_string

        hello = self._build_client_hello(
            version=0x0303,
            ciphers=[0xC02C, 0xC02B, 0x009F],
            elliptic_curves=[0x001D, 0x0017],
            ec_point_formats=[0x00],
        )

        ja3_string = compute_ja3_string(hello)
        assert ja3_string is not None
        assert ja3_string.startswith("771,")

        ja3_hash = compute_ja3(hello)
        assert ja3_hash is not None
        assert len(ja3_hash) == 32

    def test_ja3_grease_filtering(self):
        from api.network.tls_fingerprint.ja3 import compute_ja3_string

        hello = self._build_client_hello(
            ciphers=[0x0A0A, 0xC02C, 0x1A1A, 0xC02B],
            elliptic_curves=[0x0A0A, 0x001D],
        )

        ja3_string = compute_ja3_string(hello)
        assert ja3_string is not None
        parts = ja3_string.split(",")
        cipher_part = parts[1]
        assert "2570" not in cipher_part.split("-")
        assert "6682" not in cipher_part.split("-")

    def test_ja3_invalid_input(self):
        from api.network.tls_fingerprint.ja3 import compute_ja3

        assert compute_ja3(b"") is None
        assert compute_ja3(b"\x00\x01\x02") is None
        assert compute_ja3(b"\x17\x03\x03\x00\x05hello") is None

    def test_ja3_not_client_hello(self):
        import struct

        from api.network.tls_fingerprint.ja3 import compute_ja3_string

        body = b"\x00" * 40
        handshake = b"\x02" + struct.pack("!I", len(body))[1:] + body
        record = b"\x16" + struct.pack("!HH", 0x0303, len(handshake)) + handshake

        assert compute_ja3_string(record) is None

    def test_ja3_deterministic(self):
        from api.network.tls_fingerprint.ja3 import compute_ja3

        hello = self._build_client_hello()
        hash1 = compute_ja3(hello)
        hash2 = compute_ja3(hello)
        assert hash1 == hash2

    def test_ja3_different_ciphers_different_hash(self):
        from api.network.tls_fingerprint.ja3 import compute_ja3

        hello1 = self._build_client_hello(ciphers=[0xC02C, 0xC02B])
        hello2 = self._build_client_hello(ciphers=[0x009F, 0x009E])

        hash1 = compute_ja3(hello1)
        hash2 = compute_ja3(hello2)
        assert hash1 != hash2


class TestJA4Computation:

    def _build_client_hello(self, **kwargs):
        return TestJA3Computation()._build_client_hello(**kwargs)

    def _build_client_hello_with_sni_alpn(
        self,
        version=0x0303,
        ciphers=None,
        extra_extensions=None,
        include_sni=True,
        include_alpn=True,
        alpn_value=b"h2",
        elliptic_curves=None,
        ec_point_formats=None,
        sig_algs=None,
    ):
        import struct

        if ciphers is None:
            ciphers = [0xC02C, 0xC02B, 0x009F]
        if extra_extensions is None:
            extra_extensions = []
        if elliptic_curves is None:
            elliptic_curves = [0x001D, 0x0017, 0x0018]
        if ec_point_formats is None:
            ec_point_formats = [0x00]

        body = b""
        body += struct.pack("!H", version)
        body += b"\x00" * 32
        body += b"\x00"

        cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
        body += struct.pack("!H", len(cipher_bytes))
        body += cipher_bytes

        body += b"\x01\x00"

        ext_bytes = b""

        if include_sni:
            hostname = b"example.com"
            sni_data = (
                struct.pack("!HBH", len(hostname) + 3, 0, len(hostname)) + hostname
            )
            sni_ext = struct.pack("!H", len(sni_data)) + sni_data
            ext_bytes += struct.pack("!HH", 0x0000, len(sni_ext)) + sni_ext

        if elliptic_curves:
            ec_data = b"".join(struct.pack("!H", c) for c in elliptic_curves)
            ec_ext = struct.pack("!H", len(ec_data)) + ec_data
            ext_bytes += struct.pack("!HH", 0x000A, len(ec_ext)) + ec_ext

        if ec_point_formats:
            fmt_data = bytes(ec_point_formats)
            fmt_ext = bytes([len(fmt_data)]) + fmt_data
            ext_bytes += struct.pack("!HH", 0x000B, len(fmt_ext)) + fmt_ext

        if include_alpn:
            proto = alpn_value
            alpn_data = struct.pack("!H", len(proto) + 1) + bytes([len(proto)]) + proto
            ext_bytes += struct.pack("!HH", 0x0010, len(alpn_data)) + alpn_data

        if sig_algs:
            sig_data = b"".join(struct.pack("!H", s) for s in sig_algs)
            sig_ext = struct.pack("!H", len(sig_data)) + sig_data
            ext_bytes += struct.pack("!HH", 0x000D, len(sig_ext)) + sig_ext

        for ext_type in extra_extensions:
            ext_bytes += struct.pack("!HH", ext_type, 0)

        body += struct.pack("!H", len(ext_bytes))
        body += ext_bytes

        handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
        record = (
            b"\x16"
            + struct.pack("!H", 0x0301)
            + struct.pack("!H", len(handshake))
            + handshake
        )
        return record

    def test_ja4_basic_computation(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello(
            version=0x0303,
            ciphers=[0xC02C, 0xC02B, 0x009F],
        )

        ja4 = compute_ja4(hello)
        assert ja4 is not None
        parts = ja4.split("_")
        assert len(parts) == 3
        assert parts[0].startswith("t")
        assert len(parts[1]) == 12
        assert len(parts[2]) == 12

    def test_ja4_invalid_input(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        assert compute_ja4(b"") is None
        assert compute_ja4(b"\x00\x01") is None

    def test_ja4_deterministic(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello()
        hash1 = compute_ja4(hello)
        hash2 = compute_ja4(hello)
        assert hash1 == hash2

    def test_ja4_protocol_prefix(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello()

        tcp = compute_ja4(hello, protocol="t")
        quic = compute_ja4(hello, protocol="q")

        assert tcp is not None and tcp.startswith("t")
        assert quic is not None and quic.startswith("q")
        assert tcp[1:] == quic[1:]

    def test_ja4_sni_alpn_excluded_from_extension_hash(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello_with = self._build_client_hello_with_sni_alpn(
            include_sni=True,
            include_alpn=True,
            extra_extensions=[0x0017],
        )
        hello_without = self._build_client_hello_with_sni_alpn(
            include_sni=False,
            include_alpn=False,
            extra_extensions=[0x0017],
        )

        ja4_with = compute_ja4(hello_with)
        ja4_without = compute_ja4(hello_without)

        assert ja4_with is not None
        assert ja4_without is not None

        parts_with = ja4_with.split("_")
        parts_without = ja4_without.split("_")

        assert parts_with[2] == parts_without[2], (
            f"ja4_c should be identical regardless of SNI/ALPN presence: "
            f"{parts_with[2]} != {parts_without[2]}"
        )

        assert (
            parts_with[0] != parts_without[0]
        ), "ja4_a should differ because num_extensions includes SNI/ALPN"

    def test_ja4_num_extensions_includes_sni_alpn(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello_with = self._build_client_hello_with_sni_alpn(
            include_sni=True,
            include_alpn=True,
        )
        hello_without = self._build_client_hello_with_sni_alpn(
            include_sni=False,
            include_alpn=False,
        )

        ja4_with = compute_ja4(hello_with)
        ja4_without = compute_ja4(hello_without)

        assert ja4_with is not None
        assert ja4_without is not None

        ja4_a_with = ja4_with.split("_")[0]
        ja4_a_without = ja4_without.split("_")[0]

        num_ext_with = int(ja4_a_with[6:8])
        num_ext_without = int(ja4_a_without[6:8])

        assert num_ext_with == num_ext_without + 2

    def test_ja4_sig_algs_not_sorted(self):
        import hashlib

        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello_with_sni_alpn(
            sig_algs=[0x0403, 0x0201, 0x0804],
            extra_extensions=[0x0017],
        )
        ja4 = compute_ja4(hello)
        assert ja4 is not None

        original_order_str = "1027,513,2052"
        sorted_order_str = "513,1027,2052"

        ja4_c = ja4.split("_")[2]
        ext_part = ",".join(str(e) for e in sorted([10, 11, 13, 23]))
        expected_hash = hashlib.sha256(
            (ext_part + "_" + original_order_str).encode()
        ).hexdigest()[:12]
        wrong_hash = hashlib.sha256(
            (ext_part + "_" + sorted_order_str).encode()
        ).hexdigest()[:12]

        assert ja4_c == expected_hash, "ja4_c should use original sig_algs order"
        assert ja4_c != wrong_hash, "ja4_c must NOT use sorted sig_algs order"

    def test_ja4_alpn_first_last_char(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello_with_sni_alpn(
            alpn_value=b"spdy/3.1",
        )
        ja4 = compute_ja4(hello)
        assert ja4 is not None
        ja4_a = ja4.split("_")[0]
        assert ja4_a.endswith(
            "s1"
        ), f"ALPN 'spdy/3.1' should produce 's1', got '{ja4_a[-2:]}'"

    def test_ja4_alpn_single_char(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello_with_sni_alpn(
            alpn_value=b"x",
        )
        ja4 = compute_ja4(hello)
        assert ja4 is not None
        ja4_a = ja4.split("_")[0]
        assert ja4_a.endswith("xx"), f"ALPN 'x' should produce 'xx', got '{ja4_a[-2:]}'"

    def test_ja4_empty_ciphers_zero_hash(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello_with_sni_alpn(
            ciphers=[],
        )
        ja4 = compute_ja4(hello)
        assert ja4 is not None
        ja4_b = ja4.split("_")[1]
        assert (
            ja4_b == "000000000000"
        ), f"Empty ciphers should produce '000000000000', got '{ja4_b}'"

    def test_ja4_empty_extensions_zero_hash(self):
        from api.network.tls_fingerprint.ja4 import compute_ja4

        hello = self._build_client_hello_with_sni_alpn(
            include_sni=True,
            include_alpn=True,
            elliptic_curves=[],
            ec_point_formats=[],
            extra_extensions=[],
            sig_algs=None,
        )
        ja4 = compute_ja4(hello)
        assert ja4 is not None
        ja4_c = ja4.split("_")[2]
        assert (
            ja4_c == "000000000000"
        ), f"Empty extensions should produce '000000000000', got '{ja4_c}'"


class TestFeedURLSSRF:

    def test_feed_url_rejects_localhost(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        with pytest.raises(ValueError, match="localhost"):
            TLSFingerprintFeed(
                name="Bad Feed",
                url="http://127.0.0.1/feed",
            )

    def test_feed_url_rejects_localhost_name(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        with pytest.raises(ValueError, match="localhost"):
            TLSFingerprintFeed(
                name="Bad Feed",
                url="http://localhost/feed",
            )

    def test_feed_url_rejects_ipv6_loopback(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        with pytest.raises(ValueError, match="cannot point to"):
            TLSFingerprintFeed(
                name="Bad Feed",
                url="http://[::1]/feed",
            )

    def test_feed_url_rejects_private_ip(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        with pytest.raises(ValueError, match="private"):
            TLSFingerprintFeed(
                name="Bad Feed",
                url="http://192.168.1.1/feed",
            )

    def test_feed_url_rejects_10_network(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        with pytest.raises(ValueError, match="private"):
            TLSFingerprintFeed(
                name="Bad Feed",
                url="http://10.0.0.1/feed",
            )

    def test_feed_url_allows_public(self):
        from api.network.tls_fingerprint.models import TLSFingerprintFeed

        feed = TLSFingerprintFeed(
            name="Good Feed",
            url="https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
        )
        assert "abuse.ch" in feed.url


class TestFeedParsers:

    def test_parse_txt_simple(self):
        from api.network.tls_fingerprint.feed_manager import _parse_txt

        content = """
# This is a comment
e7d705a3286e19ea42f587b344ee6865
a0e9f5d64349fb13191bc781f81f42e1

# Another comment
51c64c77e60f3980eea90869b68c58a8
"""
        hashes = _parse_txt(content)
        assert len(hashes) == 3
        assert "e7d705a3286e19ea42f587b344ee6865" in hashes

    def test_parse_txt_with_metadata(self):
        from api.network.tls_fingerprint.feed_manager import _parse_txt

        content = """e7d705a3286e19ea42f587b344ee6865 Cobalt Strike
a0e9f5d64349fb13191bc781f81f42e1 Metasploit"""
        hashes = _parse_txt(content)
        assert len(hashes) == 2

    def test_parse_json_string_array(self):
        from api.network.tls_fingerprint.feed_manager import _parse_json

        content = (
            '["e7d705a3286e19ea42f587b344ee6865", "a0e9f5d64349fb13191bc781f81f42e1"]'
        )
        hashes = _parse_json(content)
        assert len(hashes) == 2

    def test_parse_json_object_array(self):
        from api.network.tls_fingerprint.feed_manager import _parse_json

        content = '[{"hash": "e7d705a3286e19ea42f587b344ee6865", "label": "CS"}, {"ja3": "a0e9f5d64349fb13191bc781f81f42e1"}]'
        hashes = _parse_json(content)
        assert len(hashes) == 2

    def test_parse_csv(self):
        from api.network.tls_fingerprint.feed_manager import _parse_csv

        content = """hash,label
e7d705a3286e19ea42f587b344ee6865,Cobalt Strike
a0e9f5d64349fb13191bc781f81f42e1,Metasploit"""
        hashes = _parse_csv(content)
        assert len(hashes) == 2

    def test_parse_csv_no_header(self):
        from api.network.tls_fingerprint.feed_manager import _parse_csv

        content = """e7d705a3286e19ea42f587b344ee6865
a0e9f5d64349fb13191bc781f81f42e1"""
        hashes = _parse_csv(content)
        assert len(hashes) == 2

    def test_parse_invalid_hashes_filtered(self):
        from api.network.tls_fingerprint.feed_manager import _parse_txt

        content = """e7d705a3286e19ea42f587b344ee6865
short
not-valid-hex!!!
a0e9f5d64349fb13191bc781f81f42e1"""
        hashes = _parse_txt(content)
        assert len(hashes) == 2

    def test_is_valid_hex(self):
        from api.network.tls_fingerprint.feed_manager import _is_valid_hex

        assert _is_valid_hex("e7d705a3286e19ea42f587b344ee6865") is True
        assert _is_valid_hex("abcdef01") is True
        assert _is_valid_hex("short") is False
        assert _is_valid_hex("not_hex!") is False
        assert _is_valid_hex("") is False


class TestCheckFingerprint:

    def _make_manager(self, blocklist=None, allowlist=None):
        from api.network.tls_fingerprint.manager import TLSFingerprintManager

        mgr = TLSFingerprintManager()
        mgr._blocklist_cache = set(blocklist or [])
        mgr._allowlist_cache = set(allowlist or [])
        mgr._initialized = True
        return mgr

    def test_hash_in_blocklist_returns_block(self):
        from api.network.tls_fingerprint.models import FingerprintAction

        mgr = self._make_manager(blocklist=["aabbccdd11223344"])
        assert mgr.check_fingerprint("aabbccdd11223344") == FingerprintAction.BLOCK

    def test_hash_in_allowlist_returns_allow(self):
        from api.network.tls_fingerprint.models import FingerprintAction

        mgr = self._make_manager(allowlist=["aabbccdd11223344"])
        assert mgr.check_fingerprint("aabbccdd11223344") == FingerprintAction.ALLOW

    def test_allowlist_takes_precedence_over_blocklist(self):
        from api.network.tls_fingerprint.models import FingerprintAction

        mgr = self._make_manager(
            blocklist=["aabbccdd11223344"],
            allowlist=["aabbccdd11223344"],
        )
        assert mgr.check_fingerprint("aabbccdd11223344") == FingerprintAction.ALLOW

    def test_unknown_hash_returns_log(self):
        from api.network.tls_fingerprint.models import FingerprintAction

        mgr = self._make_manager(blocklist=["1111111111111111"])
        assert mgr.check_fingerprint("9999999999999999") == FingerprintAction.LOG

    def test_check_normalizes_to_lowercase(self):
        from api.network.tls_fingerprint.models import FingerprintAction

        mgr = self._make_manager(blocklist=["aabbccdd11223344"])
        assert mgr.check_fingerprint("AABBCCDD11223344") == FingerprintAction.BLOCK

    def test_empty_caches_returns_log(self):
        from api.network.tls_fingerprint.models import FingerprintAction

        mgr = self._make_manager()
        assert mgr.check_fingerprint("aabbccdd11223344") == FingerprintAction.LOG


class _MockDB:

    def __init__(self):
        self.storage = {}

    async def get(self, key):
        return self.storage.get(key)

    async def set(self, key, value, expire=None):
        self.storage[key] = value


class TestBlockedLog:

    @pytest.fixture
    def mock_db(self, monkeypatch):
        import api.network.tls_fingerprint.manager as mgr_module

        mock = _MockDB()
        monkeypatch.setattr(mgr_module, "db", mock)
        return mock

    @pytest.fixture
    def manager(self):
        from api.network.tls_fingerprint.manager import TLSFingerprintManager

        mgr = TLSFingerprintManager()
        mgr._initialized = True
        return mgr

    @pytest.mark.asyncio
    async def test_log_and_retrieve_blocked(self, manager, mock_db):
        from api.network.tls_fingerprint.models import (
            BlockedConnection,
            FingerprintType,
        )

        blocked = BlockedConnection(
            hash_value="aabbccdd11223344aabbccdd11223344",
            fingerprint_type=FingerprintType.JA3,
            source_ip="192.168.1.100",
            destination_ip="10.0.0.1",
            destination_port=443,
        )
        await manager.log_blocked_connection(blocked)

        result = await manager.get_blocked_log(limit=10)
        assert len(result) == 1
        assert result[0].source_ip == "192.168.1.100"

    @pytest.mark.asyncio
    async def test_blocked_log_capped(self, manager, mock_db):
        from api.network.tls_fingerprint.models import (
            BlockedConnection,
            FingerprintType,
        )

        for i in range(1005):
            blocked = BlockedConnection(
                hash_value=f"aabbccdd{i:024d}",
                fingerprint_type=FingerprintType.JA3,
                source_ip=f"192.168.1.{i % 256}",
                destination_ip="10.0.0.1",
                destination_port=443,
            )
            await manager.log_blocked_connection(blocked)

        log_list = mock_db.storage.get("tls_fp:blocked_log", [])
        assert len(log_list) <= 1000


class TestIPValidation:

    def test_valid_ipv4(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        assert TLSEnforcer._validate_ip("192.168.1.100") is True

    def test_valid_ipv6(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        assert TLSEnforcer._validate_ip("::1") is True
        assert TLSEnforcer._validate_ip("2001:db8::1") is True

    def test_invalid_ip(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        assert TLSEnforcer._validate_ip("not-valid") is False

    def test_empty_ip(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        assert TLSEnforcer._validate_ip("") is False

    def test_partial_ip(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        assert TLSEnforcer._validate_ip("0.0.0") is False

    def test_none_ip(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        assert TLSEnforcer._validate_ip(None) is False


class TestTLSEnforcer:

    def test_get_active_rules_empty(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        enforcer = TLSEnforcer()
        rules = enforcer.get_active_rules()
        assert rules == []

    @pytest.mark.asyncio
    async def test_block_ip_rejects_invalid(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        enforcer = TLSEnforcer()
        result = await enforcer.block_ip("not-valid")
        assert result is False
        assert len(enforcer.get_active_rules()) == 0

    @pytest.mark.asyncio
    async def test_unblock_ip_rejects_invalid(self):
        from api.network.tls_fingerprint.enforcer import TLSEnforcer

        enforcer = TLSEnforcer()
        result = await enforcer.unblock_ip("0.0.0")
        assert result is False
