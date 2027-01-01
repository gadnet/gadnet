#!/usr/bin/env python3

import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
LOCALE_DIR = ROOT_DIR / "router/locale"
POT_FILE = LOCALE_DIR / "messages.pot"
BABEL_CFG = ROOT_DIR / "babel.cfg"


def main():
    print("=" * 80)
    print("Extracting translatable strings for gadnet.pl")
    print("=" * 80)

    LOCALE_DIR.mkdir(parents=True, exist_ok=True)

    if not BABEL_CFG.exists():
        print(f"[ERROR] {BABEL_CFG} not found")
        print("   Create babel.cfg file first")
        sys.exit(1)

    print(f"\n[+] Locale directory: {LOCALE_DIR}")
    print(f"[+] Configuration: {BABEL_CFG}")
    print(f"[+] Output: {POT_FILE}")
    print()

    print("[*] Extracting strings from Python files...")
    cmd = [
        "pybabel",
        "extract",
        "-F",
        str(BABEL_CFG),
        "-k",
        "_",
        "-k",
        "gettext",
        "-k",
        "N_",
        "-k",
        "gettext_noop",
        "-k",
        "ngettext:1,2",
        "-k",
        "t",
        "--project=gadnet.pl",
        "--version=1.0",
        "--copyright-holder=gadnet.pl Team",
        "--msgid-bugs-address=bugs@gadnet.pl",
        "-o",
        "router/locale/messages.pot",
        "router/api",
    ]

    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=ROOT_DIR)
        print("[OK] Extraction successful!")

        if POT_FILE.exists():
            with open(POT_FILE, encoding="utf-8") as f:
                content = f.read()
                msgid_count = content.count('msgid "') - 1
                print(f"   Found {msgid_count} translatable strings")

        print(f"\n[+] Template created: {POT_FILE}")
        print()
        print("Next steps:")
        print("  1. Update translation files (from the repository root):")
        print(
            "     pybabel update -i router/locale/messages.pot -d router/locale -l pl"
        )
        print("  2. Translate, then compile:")
        print("     pybabel compile -d router/locale")
        print("  3. Regenerate the browser catalogues:")
        print("     python scripts/tools/i18n_export_js.py")
        print()

    except subprocess.CalledProcessError as e:
        print(f"[ERROR] Extraction failed: {e}")
        if e.stderr:
            print(f"   Error: {e.stderr}")
        sys.exit(1)
    except FileNotFoundError:
        print("[ERROR] pybabel not found")
        print("   Install Babel: pip install Babel")
        sys.exit(1)


if __name__ == "__main__":
    main()
