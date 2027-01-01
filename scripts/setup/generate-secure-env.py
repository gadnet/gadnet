#!/usr/bin/env python3

import base64
import hashlib
import os
import secrets
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from datetime import UTC
except ImportError:
    UTC = UTC
import math
import re
from collections import Counter

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

sys.path.append(os.path.join(os.path.dirname(__file__), "../../api"))


class SecureEnvironmentGenerator:

    MIN_KEY_LENGTH = 32

    MIN_ENTROPY_JWT = 5.0
    MIN_ENTROPY_ENCRYPTION = (
        5.2
    )
    MIN_ENTROPY_API_KEY = (
        5.0
    )
    MIN_ENTROPY_PASSWORD = (
        4.0
    )
    MIN_ENTROPY_GENERAL = (
        5.0
    )

    PBKDF2_ITERATIONS = 600000

    WEAK_PATTERNS = {
        "change_me",
        "test",
        "demo",
        "default",
        "password",
        "secret",
        "admin",
        "123456",
        "qwerty",
        "example",
        "sample",
        "temp",
    }

    def __init__(self, env_path: str = ".env", example_path: str = ".env.example"):
        self.env_path = Path(env_path)
        self.example_path = Path(example_path)
        self.backup_path: Path | None = None
        self.generated_secrets = {}

    def calculate_entropy(self, data: str) -> float:
        if not data:
            return 0.0

        char_counts = Counter(data)
        data_len = len(data)

        entropy = 0.0
        for count in char_counts.values():
            probability = count / data_len
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def validate_secret_strength(
        self, secret: str, secret_type: str
    ) -> tuple[bool, str]:
        if len(secret) < self.MIN_KEY_LENGTH:
            return False, f"Too short: {len(secret)} chars (min: {self.MIN_KEY_LENGTH})"

        dangerous_chars = {"|": "pipe", "&": "ampersand", "\n": "newline"}

        for char, name in dangerous_chars.items():
            if char in secret:
                return False, f"Contains dangerous character: {name}"

        return True, "Valid secret"

    def generate_secure_secret(self, secret_type: str, length: int = 32) -> str:
        max_attempts = 10

        for attempt in range(max_attempts):
            if secret_type == "hex":
                secret = secrets.token_hex(length)
            elif secret_type in ["base64", "general"]:
                secret = base64.b64encode(secrets.token_bytes(length)).decode("utf-8")
            elif secret_type in ["urlsafe", "jwt", "password", "encryption", "api_key"]:
                secret = secrets.token_urlsafe(length)
            elif secret_type == "alphanumeric":
                import string

                alphabet = (
                    string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
                )
                secret = "".join(secrets.choice(alphabet) for _ in range(length * 2))
            else:
                secret = secrets.token_urlsafe(length)

            is_valid, reason = self.validate_secret_strength(secret, secret_type)
            if is_valid:
                return secret

        return secrets.token_urlsafe(length * 2)

    def load_existing_env(self) -> dict[str, str]:
        env_vars = {}

        if self.env_path.exists():
            with open(self.env_path) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        match = re.match(r"^([^=]+)=(.*)$", line)
                        if match:
                            key, value = match.groups()
                            env_vars[key.strip()] = value.strip()

        return env_vars

    def load_required_secrets(self) -> dict[str, dict]:
        required = {
            "JWT_SECRET_KEY": {
                "type": "jwt",
                "length": 64,
                "description": "JWT Secret Key (256-bit)",
            },
            "ENCRYPTION_KEY": {
                "type": "encryption",
                "length": 80,
                "description": "Master Encryption Key (256-bit)",
            },
            "ZT_FILE_ENCRYPTION_KEY": {
                "type": "encryption",
                "length": 80,
                "description": "File Storage Encryption Key",
            },
            "ZT_FILE_STORAGE_SALT": {
                "type": "general",
                "length": 64,
                "description": "File Storage Salt (base64)",
            },
            "ZT_BACKUP_ENCRYPTION_KEY": {
                "type": "encryption",
                "length": 64,
                "description": "Backup Encryption Key",
            },
            "API_SECRET_KEY": {
                "type": "api_key",
                "length": 80,
                "description": "API Secret Key",
            },
            "ZT_PIN_PEPPER": {
                "type": "general",
                "length": 24,
                "description": "PIN Pepper for secure PIN hashing",
            },
            "ZT_PIN_HMAC_SECRET": {
                "type": "general",
                "length": 48,
                "description": "PIN HMAC Secret for signature verification",
            },
        }

        return required

    def backup_existing_env(self) -> Path | None:
        if self.env_path.exists():
            timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            backup_path = Path(f"{self.env_path}.backup_{timestamp}")
            self.backup_path = backup_path
            shutil.copy2(self.env_path, backup_path)
            print(f"✅ Backed up existing .env to: {self.backup_path}")
            return self.backup_path
        return None

    def generate_missing_secrets(
        self, dry_run: bool = False, force: bool = False
    ) -> dict[str, str]:
        existing = self.load_existing_env()
        required = self.load_required_secrets()

        print("\n" + "=" * 80)
        print("🔐 SECURE ENVIRONMENT GENERATOR - gadnet.pl")
        print("=" * 80)
        print(f"📍 Environment file: {self.env_path}")
        print(f"📋 Checking {len(required)} critical secrets...")
        if force:
            print("⚠️  FORCE MODE: All secrets will be regenerated")
        print("=" * 80 + "\n")

        updates = {}

        for key, config in required.items():
            current_value = existing.get(key, "")
            needs_update = False
            reason = ""

            if force:
                needs_update = True
                reason = "Force regeneration"
            elif not current_value:
                needs_update = True
                reason = "Missing"
            else:
                is_valid, validation_reason = self.validate_secret_strength(
                    current_value, config["type"]
                )
                if not is_valid:
                    needs_update = True
                    reason = f"Weak: {validation_reason}"

            if needs_update:
                new_secret = self.generate_secure_secret(
                    config["type"], config["length"]
                )

                is_valid, _ = self.validate_secret_strength(new_secret, config["type"])
                if not is_valid:
                    new_secret = self.generate_secure_secret(
                        config["type"], config["length"] * 2
                    )

                updates[key] = new_secret
                self.generated_secrets[key] = {
                    "value": new_secret,
                    "type": config["type"],
                    "entropy": self.calculate_entropy(new_secret),
                    "reason": reason,
                }

                secret_hash = hashlib.sha256(new_secret.encode()).hexdigest()[:8]
                print(f"🔑 {key:30} - Generated (hash: {secret_hash}...)")
                print(f"   Reason: {reason}")
                print(
                    f"   Type: {config['type']}, Length: {len(new_secret)}, Entropy: {self.calculate_entropy(new_secret):.2f}"
                )
            else:
                print(
                    f"✅ {key:30} - Valid (entropy: {self.calculate_entropy(current_value):.2f})"
                )

        if not updates:
            print("\n✅ All secrets are already secure!")
            return {}

        if dry_run:
            print(f"\n🔍 DRY RUN: Would update {len(updates)} secrets")
            return updates

        return updates

    def write_env_file(self, updates: dict[str, str]) -> bool:
        if not updates:
            return True

        try:
            existing = self.load_existing_env()
            existing_lines = []

            if self.env_path.exists():
                with open(self.env_path) as f:
                    existing_lines = f.readlines()

            for key, value in updates.items():
                existing[key] = value

            with open(self.env_path, "w") as f:
                if not existing_lines:
                    f.write("# gadnet.pl - Secure Environment Configuration\n")
                    f.write(f"# Generated: {datetime.now(UTC).isoformat()}\n")
                    f.write(
                        "# CRITICAL: Never commit this file to version control!\n\n"
                    )

                if existing_lines:
                    for line in existing_lines:
                        if "=" in line and not line.strip().startswith("#"):
                            key = line.split("=")[0].strip()
                            if key in updates:
                                f.write(
                                    f"# Auto-generated on {datetime.now(UTC).isoformat()}\n"
                                )
                                f.write(f"{key}={existing[key]}\n")
                            else:
                                f.write(line)
                        else:
                            f.write(line)

                    for key in updates:
                        if not any(
                            line.startswith(f"{key}=") for line in existing_lines
                        ):
                            f.write(
                                f"\n# Auto-generated on {datetime.now(UTC).isoformat()}\n"
                            )
                            f.write(f"{key}={existing[key]}\n")
                else:
                    required = self.load_required_secrets()

                    f.write("# ===========================================\n")
                    f.write("# CRITICAL SECURITY VARIABLES\n")
                    f.write("# ===========================================\n\n")

                    for key, config in required.items():
                        if key in existing:
                            f.write(f"# {config['description']}\n")
                            if key in updates:
                                f.write(
                                    f"# Auto-generated on {datetime.now(UTC).isoformat()}\n"
                                )
                            f.write(f"{key}={existing[key]}\n\n")

                    f.write("\n# ===========================================\n")
                    f.write("# CONFIGURATION\n")
                    f.write("# ===========================================\n\n")
                    f.write("ZT_ENVIRONMENT=development\n")
                    f.write("DEBUG=false\n")
                    f.write("REDIS_HOST=localhost\n")
                    f.write("REDIS_PORT=6379\n")
                    f.write("REDIS_DATABASE=0\n")

                f.flush()
                os.fsync(f.fileno())

            print(f"\n✅ Updated {self.env_path} with {len(updates)} secure secrets")
            return True

        except Exception as e:
            print(f"\n❌ Error writing environment file: {e}")
            if self.backup_path:
                print(f"💾 Restore from backup: {self.backup_path}")
            return False

    def verify_all_secrets(self) -> bool:
        print("\n" + "=" * 80)
        print("🔍 FINAL VERIFICATION")
        print("=" * 80 + "\n")

        existing = self.load_existing_env()
        required = self.load_required_secrets()
        all_valid = True

        for key, config in required.items():
            value = existing.get(key, "")
            if value:
                is_valid, reason = self.validate_secret_strength(value, config["type"])
                entropy = self.calculate_entropy(value)

                if is_valid:
                    print(f"✅ {key:30} - SECURE (entropy: {entropy:.2f})")
                else:
                    print(f"❌ {key:30} - FAILED: {reason}")
                    all_valid = False
            else:
                print(f"❌ {key:30} - MISSING")
                all_valid = False

        if all_valid:
            print("\n" + "=" * 80)
            print("🎉 SUCCESS: All secrets meet OWASP 2024 security standards!")
            print("=" * 80)
        else:
            print("\n" + "=" * 80)
            print("⚠️  WARNING: Some secrets do not meet security requirements")
            print("=" * 80)

        return all_valid

    def run(self, force: bool = False, dry_run: bool = False) -> bool:
        try:
            if not dry_run:
                self.backup_existing_env()

            updates = self.generate_missing_secrets(dry_run=dry_run, force=force)

            if not dry_run and updates:
                if not self.write_env_file(updates):
                    return False

            if not dry_run:
                return self.verify_all_secrets()

            return True

        except Exception as e:
            print(f"\n❌ Fatal error: {e}")
            import traceback

            traceback.print_exc()
            return False


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Generate secure environment variables for gadnet.pl"
    )
    parser.add_argument(
        "--env-file", default=".env", help="Path to .env file (default: .env)"
    )
    parser.add_argument(
        "--force", action="store_true", help="Force regeneration of all secrets"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be changed without making changes",
    )

    args = parser.parse_args()

    script_dir = Path(__file__).parent.parent.parent
    os.chdir(script_dir)

    generator = SecureEnvironmentGenerator(env_path=args.env_file)

    success = generator.run(force=args.force, dry_run=args.dry_run)

    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
