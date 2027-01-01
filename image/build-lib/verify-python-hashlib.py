#!/usr/bin/env python3

import _hashlib
import ctypes
import json


def main() -> None:
    crypto = ctypes.CDLL("libcrypto.so.3")
    enable = crypto.EVP_default_properties_enable_fips
    enable.argtypes = [ctypes.c_void_p, ctypes.c_int]
    enable.restype = ctypes.c_int
    assert enable(None, 1) == 1
    try:
        assert _hashlib.get_fips_mode() == 1
        for _ in range(3):
            for constructor in (
                lambda secure: _hashlib.new("sha256", b"abc", usedforsecurity=secure),
                lambda secure: _hashlib.openssl_sha256(b"abc", usedforsecurity=secure),
            ):
                try:
                    constructor(True)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Security hashing bypassed the FIPS policy")
                assert constructor(False).hexdigest() == (
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                )
    finally:
        assert enable(None, 0) == 1
    print(json.dumps({"cve": "CVE-2026-119170", "fips_policy_regression": "passed"}))


if __name__ == "__main__":
    main()
