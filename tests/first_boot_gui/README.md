# Isolated first-boot editor tests

These tests deliberately run without `tests/conftest.py`: the editor is independent
of the API, Redis and encrypted application backends.

Run `python -m pytest tests/first_boot_gui --noconftest -o addopts=`. PyQt6 is required
for widget tests. Production obtains it through Alpine apk, not the application
virtual environment. See `docs/operations/local-first-boot-gui.md` for hardware checks.
