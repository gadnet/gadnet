from __future__ import annotations

import struct

from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

ECH_EXTENSION_TYPE = 0xFE0D


def parse_ech_from_client_hello(data: bytes) -> tuple[bool, str | None]:
    try:
        if len(data) < 11:
            return (False, None)

        offset = 0
        if data[0] == 0x16:
            offset = 5
        if offset >= len(data) or data[offset] != 0x01:
            return (False, None)

        offset += 4
        offset += 2
        offset += 32

        if offset + 1 > len(data):
            return (False, None)
        sid_len = data[offset]
        offset += 1 + sid_len

        if offset + 2 > len(data):
            return (False, None)
        cs_len = struct.unpack("!H", data[offset : offset + 2])[0]
        offset += 2 + cs_len

        if offset + 1 > len(data):
            return (False, None)
        cm_len = data[offset]
        offset += 1 + cm_len

        if offset + 2 > len(data):
            return (False, None)
        ext_total_len = struct.unpack("!H", data[offset : offset + 2])[0]
        offset += 2
        ext_end = offset + ext_total_len

        has_ech = False
        sni_value: str | None = None

        while offset + 4 <= ext_end and offset + 4 <= len(data):
            ext_type = struct.unpack("!H", data[offset : offset + 2])[0]
            ext_len = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
            offset += 4
            ext_value_end = min(offset + ext_len, len(data))

            if ext_type == ECH_EXTENSION_TYPE:
                has_ech = True
            elif ext_type == 0x0000 and ext_len >= 5:
                try:
                    sni_off = offset
                    sni_off += 2
                    if sni_off + 3 > ext_value_end:
                        offset = ext_value_end
                        continue
                    name_type = data[sni_off]
                    sni_off += 1
                    name_len = struct.unpack("!H", data[sni_off : sni_off + 2])[0]
                    sni_off += 2
                    if name_type == 0 and sni_off + name_len <= ext_value_end:
                        sni_value = data[sni_off : sni_off + name_len].decode(
                            "ascii", errors="replace"
                        )
                except (struct.error, IndexError, UnicodeDecodeError) as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )

            offset = ext_value_end

        return (has_ech, sni_value)
    except (struct.error, IndexError, ValueError):
        return (False, None)


__all__ = [
    "ECH_EXTENSION_TYPE",
    "parse_ech_from_client_hello",
]
