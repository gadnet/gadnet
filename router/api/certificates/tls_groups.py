import ssl
from struct import unpack_from

_GROUP_NAMES = {
    23: "secp256r1",
    24: "secp384r1",
    25: "secp521r1",
    29: "X25519",
    30: "X448",
    256: "ffdhe2048",
    257: "ffdhe3072",
    258: "ffdhe4096",
    259: "ffdhe6144",
    260: "ffdhe8192",
    4587: "SecP256r1MLKEM768",
    4588: "X25519MLKEM768",
    4589: "SecP384r1MLKEM1024",
}
_CANONICAL_NAMES = {name.casefold(): name for name in _GROUP_NAMES.values()}


def negotiated_group(ssl_object: object) -> str | None:
    native = getattr(ssl_object, "group", None)
    try:
        name = native() if callable(native) else None
    except (NotImplementedError, ssl.SSLError):
        name = None
    if name is None:
        name = getattr(ssl_object, "_gadnet_group", None)
    if not isinstance(name, str) or not name or name.casefold() == "unknown":
        return None
    return _CANONICAL_NAMES.get(name.casefold(), name)


def _server_hello_group(data: bytes) -> str | None:
    if len(data) < 44 or int.from_bytes(data[1:4], "big") != len(data) - 4:
        return None
    offset = 42 + data[38]
    if offset + 2 > len(data):
        return None
    (extension_length,) = unpack_from("!H", data, offset)
    offset += 2
    if offset + extension_length != len(data):
        return None
    while offset + 4 <= len(data):
        kind, length = unpack_from("!HH", data, offset)
        offset += 4
        if offset + length > len(data):
            return None
        if kind == 51:
            if length <= 4:
                return None
            group, key_length = unpack_from("!HH", data, offset)
            return _GROUP_NAMES.get(group) if key_length == length - 4 else None
        offset += length
    return None


def _capture_server_hello(
    connection, direction, version, content_type, message_type, data
) -> None:
    if direction == "write" and content_type == 22 and message_type == 2:
        if group := _server_hello_group(data):
            connection._gadnet_group = group


def install_negotiated_group_capture(context: ssl.SSLContext) -> None:
    if hasattr(ssl.SSLObject, "group") or not hasattr(type(context), "_msg_callback"):
        return
    if context._msg_callback is None:
        context._msg_callback = _capture_server_hello
