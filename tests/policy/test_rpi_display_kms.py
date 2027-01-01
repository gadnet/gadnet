from __future__ import annotations

import re
from pathlib import Path

from tests.policy.test_rpi_fan_module_loaded import _shipped_kernel_modules

REPO = Path(__file__).resolve().parents[2]
DEPLOYMENT_DIR = REPO / "scripts" / "deployment"
PACKAGES_SH = DEPLOYMENT_DIR.parents[1] / "image" / "build-lib" / "alpine-packages.sh"
RPI_CONF_SH = DEPLOYMENT_DIR.parents[1] / "image" / "build-lib" / "rpi-configuration.sh"
GUI_START = REPO / "router" / "system" / "first-boot" / "config-gui-start.sh"
PROGRESS_START = REPO / "router" / "system" / "first-boot" / "progress-gui-start.sh"
GUI_DISPLAY = REPO / "router" / "system" / "first-boot" / "gui-display.sh"
FIRST_BOOT_INITD = REPO / "router" / "system" / "init.d" / "first-boot"


def test_vc4_is_a_shipped_kernel_module() -> None:
    assert "vc4" in _shipped_kernel_modules()


def test_vc4_is_not_loaded_by_openrc_modules() -> None:
    assert not (
        REPO / "router" / "system" / "modules-load.d" / "rpi-display.conf"
    ).exists()
    for conf in (REPO / "router" / "system" / "modules-load.d").glob("*.conf"):
        names = [
            line.split("#", 1)[0].strip()
            for line in conf.read_text(encoding="utf-8").splitlines()
        ]
        assert "vc4" not in names, f"{conf.name} loads vc4 synchronously at boot"


def test_image_build_requires_vc4_and_drops_the_old_conf() -> None:
    text = PACKAGES_SH.read_text(encoding="utf-8")
    assert "'vc4.ko*'" in text
    assert 'rm -f "$MOUNT_DIR/etc/modules-load.d/rpi-display.conf"' in text
    assert 'modules-load.d/rpi-display.conf" "$MOUNT_DIR' not in text


def test_config_txt_enables_kms_and_keeps_its_overlay() -> None:
    text = RPI_CONF_SH.read_text(encoding="utf-8")
    assert re.search(r"^dtoverlay=vc4-kms-v3d-pi5,noaudio$", text, re.MULTILINE)
    assert r"sed -i '/^dtoverlay=vc4-kms-v3d-pi5\(,.*\)\?$/d'" in text
    cleanup = text[text.index("Cleaning up unneeded boot overlays") :]
    assert '! -name "vc4-kms-v3d-pi5.dtbo"' in cleanup


def test_cmdline_reboots_after_a_kernel_panic() -> None:
    lines = [
        line
        for line in RPI_CONF_SH.read_text(encoding="utf-8").splitlines()
        if line.startswith("console=")
    ]
    assert len(lines) == 2
    assert all(re.search(r"\bpanic=\d+\b", line) for line in lines)


def test_modprobe_vc4_only_in_the_background() -> None:
    text = GUI_DISPLAY.read_text(encoding="utf-8")
    calls = [line.strip() for line in text.splitlines() if "modprobe vc4" in line]
    calls = [c for c in calls if not c.startswith(("#", "echo"))]
    assert calls == ["exec modprobe vc4 </dev/null >/dev/null 2>&1"], calls
    start = text.index("for supplier in $GUI_VC4_SUPPLIERS")
    job = text[start : text.index(") 8>&- 9>&- &", start)]
    assert job.count('modprobe "$supplier"') == 1, job


def test_hdmi_ddc_driver_is_a_vc4_supplier() -> None:
    text = GUI_DISPLAY.read_text(encoding="utf-8")
    assert re.search(r'GUI_VC4_SUPPLIERS:=[^"]*i2c_brcmstb', text)
    assert "i2c_brcmstb" in _shipped_kernel_modules()
    assert "'i2c-brcmstb.ko*'" in PACKAGES_SH.read_text(encoding="utf-8")


def test_hdmi_audio_codec_is_a_vc4_supplier() -> None:
    text = GUI_DISPLAY.read_text(encoding="utf-8")
    assert re.search(r'GUI_VC4_SUPPLIERS:=[^"]*snd_soc_hdmi_codec', text)
    assert "snd_soc_hdmi_codec" in _shipped_kernel_modules()
    assert "'snd-soc-hdmi-codec.ko*'" in PACKAGES_SH.read_text(encoding="utf-8")


def test_launchers_leave_for_the_console_when_vc4_hangs() -> None:
    text = GUI_START.read_text(encoding="utf-8")
    assert text.index("gui_wait_for_kms") < text.index(
        'console_fallback "no framebuffer"'
    )
    assert re.search(r"timeout\)\s+console_fallback", text)
    assert re.search(r"skipped\)\s+console_fallback", text)
    assert 'console_fallback "no KMS display driver' in text
    assert "timeout | skipped" in PROGRESS_START.read_text(encoding="utf-8")


def test_init_script_bounds_the_launcher_until_the_gui_is_on_screen() -> None:
    text = FIRST_BOOT_INITD.read_text(encoding="utf-8")
    assert '/bin/bash "$1" &' in text
    assert "FIRST_BOOT_GUI_DETECT_TIMEOUT_SEC" in text
    assert "/run/gadnet/config-gui.active" in text
    assert '_run_config_launcher "$_config_launcher"' in text
    gui = GUI_START.read_text(encoding="utf-8")
    assert gui.index("touch /run/gadnet/config-gui.active") < gui.index("openvt -c")
