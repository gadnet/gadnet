import builtins
import json

import pytest

from api.core.db_utils.bytes_json import bytes_object_hook
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.mark.parametrize(
    "value",
    [
        {},
        {"__bytes__": False, "data": "YWJj"},
        {"__bytes__": 1, "data": "YWJj"},
        {"__bytes__": True, "data": "YWJj"},
        {"__bytes__": True, "data": ""},
    ],
)
def test_shared_hook_contract(value):
    backend = object.__new__(EncryptedFileBackend)
    assert backend._bytes_deserializer(value) == bytes_object_hook(value)


@pytest.mark.parametrize(
    "value", [{"__bytes__": True}, {"__bytes__": True, "data": "abcde"}]
)
def test_invalid_envelopes_keep_the_original_failure(value):
    backend = object.__new__(EncryptedFileBackend)
    with pytest.raises(Exception) as expected:
        bytes_object_hook(value)
    with pytest.raises(type(expected.value)):
        backend._bytes_deserializer(value)


def test_nested_decode_retains_instance_hook_and_avoids_import(monkeypatch):
    backend = object.__new__(EncryptedFileBackend)
    original_import = builtins.__import__

    def checked_import(name, *args, **kwargs):
        if name.endswith("db_utils.bytes_json"):
            raise AssertionError("Bytes helper must already be imported")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", checked_import)
    value = json.loads(
        '{"nested":{"__bytes__":true,"data":"YWJj"},"regular":{"n":1}}',
        object_hook=backend._bytes_deserializer,
    )
    assert value == {"nested": b"abc", "regular": {"n": 1}}


def test_subclass_override_is_still_used_by_decoder():
    class CustomBackend(EncryptedFileBackend):
        def _bytes_deserializer(self, value):
            return {"custom": True}

    backend = object.__new__(CustomBackend)
    assert json.loads("{}", object_hook=backend._bytes_deserializer) == {"custom": True}
