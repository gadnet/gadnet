import asyncio
import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "nat_scan_benchmark", ROOT / "scripts/tools/benchmark_nat_scan.py"
)
assert SPEC and SPEC.loader
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)
nat = benchmark.load_nat(ROOT / "router/api/network/dynamic_hairpin.py")
Storage = benchmark.load_storage(
    ROOT / "router/api/infrastructure/persistence/encrypted_file_backend.py"
)
CONTRACT = json.loads(
    (ROOT / "tests/fixtures/performance/nat-rule-contract.json").read_text()
)


@pytest.mark.parametrize("case", CONTRACT)
def test_rule_text_and_order_match_previous_deployed_contract(case):
    rules = nat.rules_for(
        [nat.Mapping(*row) for row in case["mappings"]], case["scopes"]
    )
    assert list(rules) == case["rules"]
    assert not any("accept" in line for line in rules[2] + rules[3])


@pytest.mark.parametrize(
    "field,value",
    [(1, "192.0.2.1; flush ruleset"), (3, "not-an-ip"), (2, 0), (4, 65536)],
)
def test_bad_mapping_cannot_produce_rules(field, value):
    row = ["tcp", "192.0.2.10", 1234, "203.0.113.1", 45000]
    row[field] = value
    with pytest.raises(ValueError):
        nat.rules_for([nat.Mapping(*row)], ["192.0.2.0/24"])


def test_bad_scope_cannot_produce_rules():
    with pytest.raises(ValueError):
        nat.rules_for(
            [nat.Mapping("udp", "192.0.2.1", 1234, "203.0.113.1", 45000)],
            ["192.0.2.0/24; flush ruleset"],
        )


@pytest.fixture
def storage(tmp_path):
    subject = Storage()
    subject.data_dir = tmp_path
    (tmp_path / "general").mkdir()
    return subject


@pytest.mark.parametrize(
    "pattern",
    [
        "*",
        "users:*",
        "users:alice",
        "*:alice",
        "user?_*",
        "user[sz]:*",
        "[!x]*",
        "users/*",
        "é:*",
        "",
        ".enc",
        "*.enc",
    ],
)
def test_candidates_preserve_existing_filename_filter(storage, pattern):
    names = [
        "users_alice.enc",
        "users_bob.enc",
        "devices_x.enc",
        "users_bob.json",
        ".enc",
        ".hidden.enc",
        "é_x.enc",
        "unrelated_" + "f" * 64 + ".enc",
    ]
    if os.name != "nt":
        names.append("unrelated_" + "a" * 64 + "\n.enc")
    for name in names:
        (storage.data_dir / "general" / name).touch()
    (storage.data_dir / "ignore-file").touch()
    expected = {
        p
        for p in (storage.data_dir / "general").glob("*.enc")
        if pattern == "*" or storage._filename_could_match(p, pattern)
    }
    assert set(storage._key_file_candidates(pattern)) == expected


def test_hashed_name_remains_candidate_for_suffix_pattern(storage):
    path = storage.data_dir / "general" / ("general_" + "b" * 64 + ".enc")
    path.touch()
    assert list(storage._key_file_candidates("*:admin")) == [path]


@pytest.mark.skipif(os.name == "nt", reason="Newline filenames require POSIX")
def test_hash_filter_keeps_terminal_newline_compatibility(storage):
    path = storage.data_dir / "general" / ("general_" + "b" * 64 + "\n.enc")
    path.touch()
    assert storage._filename_could_match(path, "*:admin")
    assert list(storage._key_file_candidates("*:admin")) == [path]


def test_add_delete_and_new_category_visible_without_cache(storage):
    assert not list(storage._key_file_candidates("users:*"))
    category = storage.data_dir / "users"
    category.mkdir()
    path = category / "users_alice.enc"
    path.touch()
    assert list(storage._key_file_candidates("users:*")) == [path]
    path.unlink()
    assert not list(storage._key_file_candidates("users:*"))


def test_unavailable_category_does_not_hide_healthy_keys(storage, monkeypatch):
    denied = storage.data_dir / "unavailable"
    denied.mkdir()
    good = storage.data_dir / "general" / "users_alice.enc"
    good.touch()
    original = benchmark.os.scandir

    def scandir(path):
        if Path(path) == denied:
            raise PermissionError("category unavailable")
        return original(path)

    monkeypatch.setattr(benchmark.os, "scandir", scandir)
    assert list(storage._key_file_candidates("users:*")) == [good]


def test_lossy_names_are_still_filtered_after_decryption(storage):
    path = storage.data_dir / "general" / "users_bob.enc"
    path.touch()

    async def load(_path):
        return {"users_bob": 1, "users:bob": 2, "users:bob:expires": 4102444800}

    storage._load_encrypted_file = load
    assert asyncio.run(storage.keys("users:*")) == ["users:bob"]


def test_decryption_failure_does_not_hide_other_candidates(storage):
    for name in ["users_bad.enc", "users_good.enc"]:
        (storage.data_dir / "general" / name).touch()

    async def load(path):
        if "bad" in path.name:
            raise ValueError("corrupt ciphertext")
        return {"users:good": 1}

    storage._load_encrypted_file = load
    assert asyncio.run(storage.keys("users:*")) == ["users:good"]


@pytest.mark.skipif(os.name != "nt", reason="Windows glob case compatibility")
def test_windows_extension_case_compatibility(storage):
    path = storage.data_dir / "general" / "users_alice.ENC"
    path.touch()
    assert list(storage._key_file_candidates("users:*")) == [path]
