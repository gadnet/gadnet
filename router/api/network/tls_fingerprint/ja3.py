#!/usr/bin/env python3

import hashlib
import struct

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


def _is_grease(value: int) -> bool:
    return value in _GREASE_VALUES


def compute_ja3(client_hello: bytes) -> str | None:
    try:
        ja3_string = compute_ja3_string(client_hello)
        if ja3_string is None:
            return None
        return hashlib.md5(ja3_string.encode(), usedforsecurity=False).hexdigest()
    except Exception:
        return None


def compute_ja3_string(client_hello: bytes) -> str | None:
    try:
        offset = 0
        data = client_hello

        if len(data) < 5:
            return None

        content_type = data[0]
        if content_type != 0x16:
            return None

        record_length = struct.unpack_from("!H", data, 3)[0]
        offset = 5

        if len(data) < offset + record_length:
            return None

        if len(data) < offset + 4:
            return None

        handshake_type = data[offset]
        if handshake_type != 0x01:
            return None

        handshake_length = (
            (data[offset + 1] << 16) | (data[offset + 2] << 8) | data[offset + 3]
        )
        offset += 4

        if len(data) < offset + handshake_length:
            return None

        if len(data) < offset + 2:
            return None
        tls_version = struct.unpack_from("!H", data, offset)[0]
        offset += 2

        offset += 32

        if len(data) < offset + 1:
            return None
        session_id_length = data[offset]
        offset += 1 + session_id_length

        if len(data) < offset + 2:
            return None
        cipher_suites_length = struct.unpack_from("!H", data, offset)[0]
        offset += 2

        ciphers = []
        cipher_end = offset + cipher_suites_length
        while offset + 2 <= cipher_end:
            cipher = struct.unpack_from("!H", data, offset)[0]
            offset += 2
            if not _is_grease(cipher):
                ciphers.append(str(cipher))

        if len(data) < offset + 1:
            return None
        compression_length = data[offset]
        offset += 1 + compression_length

        extensions, elliptic_curves, ec_point_formats = _ja3_extensions(data, offset)

        ja3_parts = [
            str(tls_version),
            "-".join(ciphers),
            "-".join(extensions),
            "-".join(elliptic_curves),
            "-".join(ec_point_formats),
        ]

        return ",".join(ja3_parts)

    except (struct.error, IndexError, ValueError):
        return None


def _ja3_extensions(data: bytes, offset: int) -> tuple[list[str], list[str], list[str]]:
    extensions = []
    elliptic_curves = []
    ec_point_formats = []

    if offset + 2 <= len(data):
        extensions_length = struct.unpack_from("!H", data, offset)[0]
        offset += 2
        extensions_end = offset + extensions_length

        while offset + 4 <= extensions_end:
            ext_type = struct.unpack_from("!H", data, offset)[0]
            ext_length = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4

            if not _is_grease(ext_type):
                extensions.append(str(ext_type))

                if ext_type == 0x000A and ext_length >= 2:
                    groups_length = struct.unpack_from("!H", data, offset)[0]
                    groups_offset = offset + 2
                    groups_end = groups_offset + groups_length
                    while groups_offset + 2 <= groups_end:
                        group = struct.unpack_from("!H", data, groups_offset)[0]
                        groups_offset += 2
                        if not _is_grease(group):
                            elliptic_curves.append(str(group))

                elif ext_type == 0x000B and ext_length >= 1:
                    formats_length = data[offset]
                    for i in range(formats_length):
                        if offset + 1 + i < len(data):
                            ec_point_formats.append(str(data[offset + 1 + i]))

            offset += ext_length
    return extensions, elliptic_curves, ec_point_formats


__all__ = ["compute_ja3", "compute_ja3_string"]
