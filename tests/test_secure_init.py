#!/usr/bin/env python3

import os
import sys
from pathlib import Path

if sys.platform == "win32":
    if "_pytest" not in sys.modules:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    os.environ["PYTHONIOENCODING"] = "utf-8"

env_path = Path(".env")
if env_path.exists():
    print("Loading .env file...")
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ[key.strip()] = value.strip()

print("\n" + "=" * 80)
print("ENVIRONMENT VARIABLES TEST")
print("=" * 80)

keys_to_check = [
    "ZT_ENVIRONMENT",
    "REDIS_PASSWORD",
    "JWT_SECRET_KEY",
    "ENCRYPTION_KEY",
    "ZT_FILE_ENCRYPTION_KEY",
    "ZT_FILE_STORAGE_SALT",
    "ZT_BACKUP_ENCRYPTION_KEY",
    "API_SECRET_KEY",
]

for key in keys_to_check:
    value = os.getenv(key)
    if value:
        display = value[:10] + "..." if len(value) > 10 else value
        print(f"✅ {key:30} = {display} (length: {len(value)})")
    else:
        print(f"❌ {key:30} = NOT SET")

print("\n" + "=" * 80)
print("CRYPTOGRAPHIC VALIDATION TEST")
print("=" * 80)

sys.path.append("api")
from api.infrastructure.security.crypto_utils import CryptoUtils

for key_name in ["JWT_SECRET_KEY", "ENCRYPTION_KEY", "API_SECRET_KEY"]:
    value = os.getenv(key_name)
    if value:
        result = CryptoUtils.validate_key_strength(
            value, "jwt" if "JWT" in key_name else "encryption"
        )
        print(f"\n{key_name}:")
        print(f"  Valid: {result['valid']}")
        print(f"  Strength: {result['strength']}")
        print(f"  Entropy: {result['entropy']}")
        if not result["valid"]:
            print(f"  Issues: {result['issues']}")

print("\n" + "=" * 80)
print("TEST COMPLETE")
print("=" * 80)
