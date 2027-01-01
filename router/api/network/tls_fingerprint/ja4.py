#!/usr/bin/env python3

import hashlib
import struct

from api.infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
_GREASE_VALUES = frozenset(
    {
        0x0A0A,
        0x1A1A,
        0x2A2A,
        0x3A3A,
        0x4A4A,
        0x5A5A,
        0x6A6A,
        0x7A7A,
        0x8A8A,
        0x9A9A,
        0xAAAA,
        0xBABA,
        0xCACA,
        0xDADA,
        0xEAEA,
        0xFAFA,
    }
)

_JA4_HASH_EXCLUDED_EXTENSIONS = frozenset({0x0000, 0x0010})

_TLS_VERSION_MAP = {
    0x0301: "10",
    0x0302: "11",
    0x0303: "12",
    0x0304: "13",
}


def _is_grease(value: int) -> bool:
    return value in _GREASE_VALUES


def compute_ja4(client_hello: bytes, protocol: str = "t") -> str | None:
    try:
        parsed = _parse_client_hello(client_hello)
        if parsed is None:
            return None

        tls_version = parsed["tls_version"]
        ciphers = parsed["ciphers"]
        extensions = parsed["extensions"]
        sni = parsed["sni"]
        alpn = parsed["alpn"]
        sig_algs = parsed["signature_algorithms"]

        effective_version = tls_version
        if parsed.get("supported_versions"):
            for sv in parsed["supported_versions"]:
                if not _is_grease(sv) and sv in _TLS_VERSION_MAP:
                    effective_version = sv
                    break

        version_str = _TLS_VERSION_MAP.get(effective_version, "00")

        sni_indicator = "d" if sni else "i"

        num_ciphers = min(len(ciphers), 99)

        num_extensions = min(len(extensions), 99)

        alpn_str = "00"
        if alpn:
            first_alpn = alpn[0]
            if len(first_alpn) >= 2:
                alpn_str = first_alpn[0] + first_alpn[-1]
            elif len(first_alpn) == 1:
                alpn_str = first_alpn[0] + first_alpn[0]

        ja4_a = f"{protocol}{version_str}{sni_indicator}{num_ciphers:02d}{num_extensions:02d}{alpn_str}"

        sorted_ciphers = sorted(ciphers)
        if not sorted_ciphers:
            ja4_b = "000000000000"
        else:
            cipher_str = ",".join(str(c) for c in sorted_ciphers)
            ja4_b = hashlib.sha256(cipher_str.encode()).hexdigest()[:12]

        hash_extensions = [
            e for e in extensions if e not in _JA4_HASH_EXCLUDED_EXTENSIONS
        ]
        sorted_extensions = sorted(hash_extensions)
        if not sorted_extensions and not sig_algs:
            ja4_c = "000000000000"
        else:
            ext_str = ",".join(str(e) for e in sorted_extensions)
            if sig_algs:
                sig_str = ",".join(str(s) for s in sig_algs)
                ext_str += "_" + sig_str
            ja4_c = hashlib.sha256(ext_str.encode()).hexdigest()[:12]

        return f"{ja4_a}_{ja4_b}_{ja4_c}"

    except Exception:
        return None


_TLS_UINT16 = struct.Struct("!H")
_TLS_EXTENSION_HEADER = struct.Struct("!HH")


def _parse_client_hello(data: bytes) -> dict | None:
    try:
        if len(data) < 11 or data[0] != 0x16 or data[5] != 0x01:
            return None
        tls_version = _TLS_UINT16.unpack_from(data, 9)[0]

        session_offset = 43
        if session_offset >= len(data):
            return None
        offset = session_offset + 1 + data[session_offset]
        cipher_length = _TLS_UINT16.unpack_from(data, offset)[0]
        offset += 2
        cipher_end = offset + cipher_length
        ciphers: list[int] = []
        _append_ja4_uint16s(data, offset, cipher_end, ciphers, discard_grease=True)
        offset += 2 * (cipher_length // 2)

        offset += 1 + data[offset]
        parsed = _parse_ja4_extensions(data, offset)
        parsed["tls_version"] = tls_version
        parsed["ciphers"] = ciphers
        return parsed
    except (struct.error, IndexError, ValueError):
        return None


def _append_ja4_uint16s(
    data: bytes, offset: int, end: int, values: list[int], *, discard_grease: bool
) -> None:
    while offset + 2 <= end:
        value = _TLS_UINT16.unpack_from(data, offset)[0]
        if not discard_grease or not _is_grease(value):
            values.append(value)
        offset += 2


def _append_ja4_alpn(data: bytes, offset: int, values: list[str]) -> None:
    length = _TLS_UINT16.unpack_from(data, offset)[0]
    offset += 2
    end = offset + length
    while offset < end:
        length = data[offset]
        offset += 1
        if offset + length <= end:
            values.append(
                data[offset : offset + length].decode("ascii", errors="ignore")
            )
        offset += length


def _parse_ja4_extensions(data: bytes, offset: int) -> dict:
    extensions: list[int] = []
    sni = None
    alpn: list[str] = []
    signature_algorithms: list[int] = []
    supported_versions: list[int] = []

    if offset + 2 <= len(data):
        total_length = _TLS_UINT16.unpack_from(data, offset)[0]
        offset += 2
        end = offset + total_length
        while offset + 4 <= end:
            ext_type, ext_length = _TLS_EXTENSION_HEADER.unpack_from(data, offset)
            start = offset + 4
            offset = start + ext_length
            if _is_grease(ext_type):
                continue
            extensions.append(ext_type)

            try:
                if ext_type == 0x0000 and ext_length >= 5 and data[start + 2] == 0:
                    name_length = _TLS_UINT16.unpack_from(data, start + 3)[0]
                    sni = data[start + 5 : start + 5 + name_length].decode(
                        "ascii", errors="ignore"
                    )
                elif ext_type == 0x0010 and ext_length >= 2:
                    _append_ja4_alpn(data, start, alpn)
                elif ext_type == 0x000D and ext_length >= 2:
                    length = _TLS_UINT16.unpack_from(data, start)[0]
                    _append_ja4_uint16s(
                        data,
                        start + 2,
                        start + 2 + length,
                        signature_algorithms,
                        discard_grease=True,
                    )
                elif ext_type == 0x002B and ext_length >= 1:
                    length = data[start]
                    _append_ja4_uint16s(
                        data,
                        start + 1,
                        start + 1 + length,
                        supported_versions,
                        discard_grease=False,
                    )
            except (struct.error, IndexError) as exc:
                _audit_silent_logger.debug(
                    "Incomplete JA4 extension data", exc_info=exc
                )

    return {
        "extensions": extensions,
        "sni": sni,
        "alpn": alpn,
        "signature_algorithms": signature_algorithms,
        "supported_versions": supported_versions,
    }


__all__ = ["compute_ja4"]
