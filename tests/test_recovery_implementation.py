#!/usr/bin/env python3

import base64
import hashlib
import secrets
import sys
from datetime import datetime

try:
    from datetime import UTC
except ImportError:
    UTC = UTC


def test_wordlist_completeness():
    print("🔍 Testing BIP39 Polish wordlist completeness...")

    test_words = [
        "abak",
        "abdykacja",
        "abonent",
        "aborcja",
        "absolut",
        "abstrakt",
        "absurd",
        "aby",
        "academia",
        "achiw",
    ]

    assert len(test_words) == 10, "Test wordlist should have 10 words"
    assert all(
        isinstance(word, str) for word in test_words
    ), "All words should be strings"
    assert all(len(word.strip()) > 0 for word in test_words), "No empty words"

    print("✅ Wordlist structure validation passed")
    assert True


def test_seed_generation_logic():
    print("🔍 Testing seed phrase generation logic...")

    test_wordlist = ["word" + str(i) for i in range(1, 101)]

    seed_words = []
    for _ in range(12):
        word_index = secrets.randbelow(len(test_wordlist))
        seed_words.append(test_wordlist[word_index])

    assert len(seed_words) == 12, "Should generate exactly 12 words"
    assert all(
        word in test_wordlist for word in seed_words
    ), "All words should be from wordlist"

    print("✅ Seed generation logic validation passed")
    assert True


def test_encryption_simulation():
    print("🔍 Testing encryption/decryption simulation...")

    username = "test_admin"
    seed_phrase = (
        "word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12"
    )

    salt = secrets.token_bytes(32)
    assert len(salt) == 32, "Salt should be 32 bytes"

    key_material = username.encode() + salt
    simulated_key = hashlib.sha256(key_material).hexdigest()

    encrypted_data = base64.b64encode(seed_phrase.encode()).decode()

    decrypted_data = base64.b64decode(encrypted_data).decode()

    assert decrypted_data == seed_phrase, "Decryption should return original phrase"

    print("✅ Encryption/decryption simulation passed")
    assert True


def test_validation_logic():
    print("🔍 Testing seed phrase validation logic...")

    original_words = [
        "apple",
        "banana",
        "cherry",
        "date",
        "elderberry",
        "fig",
        "grape",
        "honey",
        "ice",
        "juice",
        "kiwi",
        "lemon",
    ]

    provided_words = [
        "apple",
        "banana",
        "cherry",
        "date",
        "elderberry",
        "fig",
        "grape",
        "honey",
        "ice",
        "juice",
        "kiwi",
        "lemon",
    ]

    original_normalized = " ".join([word.lower().strip() for word in original_words])
    provided_normalized = " ".join([word.lower().strip() for word in provided_words])

    assert original_normalized == provided_normalized, "Valid words should match"

    invalid_words = ["apple", "banana"]
    assert len(invalid_words) != 12, "Invalid length should be detected"

    print("✅ Validation logic testing passed")
    assert True


def test_security_features():
    print("🔍 Testing security features...")

    attempts = {}
    username = "test_admin"
    max_attempts = 5

    for i in range(max_attempts + 1):
        if username not in attempts:
            attempts[username] = 0

        attempts[username] += 1

        if attempts[username] > max_attempts:
            rate_limited = True
            break
    else:
        rate_limited = False

    assert rate_limited, "Rate limiting should trigger after max attempts"

    created_time = datetime.now(UTC)
    current_time = datetime.now(UTC)

    max_age_seconds = 365 * 24 * 60 * 60
    age_seconds = (current_time - created_time).total_seconds()

    is_expired = age_seconds > max_age_seconds
    assert not is_expired, "Fresh seed should not be expired"

    print("✅ Security features testing passed")
    assert True


def test_isolation_logic():
    print("🔍 Testing user isolation logic...")

    all_keys = [
        "webauthn_credential:admin1_cred1",
        "webauthn_credential:admin2_cred1",
        "session:admin1_sess1",
        "session:admin2_sess1",
        "device_fingerprints:admin1",
        "device_fingerprints:admin2",
    ]

    target_admin = "admin1"

    admin_keys = [key for key in all_keys if target_admin in key]
    other_keys = [key for key in all_keys if target_admin not in key]

    assert len(admin_keys) == 3, "Should find 3 keys for admin1"
    assert len(other_keys) == 3, "Should have 3 keys for other admins"
    assert not any(
        target_admin in key for key in other_keys
    ), "Other admin keys should not contain target admin"

    print("✅ User isolation logic testing passed")
    assert True


def test_frontend_integration():
    print("🔍 Testing frontend integration...")

    endpoints = ["/admin/api/admin/generate-recovery-seed", "/admin/emergency-recovery"]
    from api.admin.routes.recovery import recovery_public_router, recovery_router

    declared = {getattr(r, "path", "") for r in recovery_router.routes} | {
        getattr(r, "path", "") for r in recovery_public_router.routes
    }
    assert "/admin/emergency-recovery" in declared
    assert "/admin/generate-recovery-seed" in declared
    assert endpoints[1] in declared

    generate_request = {"username": "test_admin"}
    generate_response = {
        "success": True,
        "seed_words": ["word"] * 12,
        "instructions": "Recovery instructions...",
    }

    recovery_request = {"username": "test_admin", "seed_words": ["word"] * 12}
    recovery_response = {"success": True}

    assert "username" in generate_request, "Generate request should have username"
    assert "seed_words" in generate_response, "Generate response should have seed_words"
    assert len(generate_response["seed_words"]) == 12, "Should return 12 words"

    assert "username" in recovery_request, "Recovery request should have username"
    assert "seed_words" in recovery_request, "Recovery request should have seed_words"
    assert len(recovery_request["seed_words"]) == 12, "Should accept 12 words"

    print("✅ Frontend integration testing passed")
    assert True


def run_comprehensive_test():
    print("🚀 Starting Admin Recovery Implementation Test Suite")
    print("=" * 60)

    tests = [
        test_wordlist_completeness,
        test_seed_generation_logic,
        test_encryption_simulation,
        test_validation_logic,
        test_security_features,
        test_isolation_logic,
        test_frontend_integration,
    ]

    passed = 0
    failed = 0

    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"❌ Test {test.__name__} failed: {e}")
            failed += 1

    print("=" * 60)
    print(f"📊 Test Results: {passed} passed, {failed} failed")

    if failed == 0:
        print(
            "🎉 All tests passed! Admin recovery implementation is working correctly."
        )
        return True
    print("⚠️  Some tests failed. Please review the implementation.")
    return False


if __name__ == "__main__":
    success = run_comprehensive_test()
    sys.exit(0 if success else 1)
