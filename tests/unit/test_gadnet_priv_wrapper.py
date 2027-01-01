from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

WRAPPER = (
    Path(__file__).resolve().parents[2] / "scripts" / "security" / "gadnet-priv.sh"
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("sh"),
    reason="gadnet-priv.sh requires a POSIX shell",
)


def _run(*args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["sh", str(WRAPPER), *args],
        input=stdin,
        capture_output=True,
        timeout=10,
        check=False,
    )


class TestUsageAndDispatch:
    def test_no_args_exits_2(self) -> None:
        result = _run()
        assert result.returncode == 2

    def test_help_exits_2(self) -> None:
        for flag in ("-h", "--help", "help"):
            result = _run(flag)
            assert result.returncode == 2, flag

    def test_unknown_subcommand_exits_1(self) -> None:
        result = _run("definitely-not-a-subcommand", "/etc/gadnet/x")
        assert result.returncode == 1
        assert b"unknown subcommand" in result.stderr

    @pytest.mark.parametrize(
        "args",
        [(), ("0",), ("-1",), ("0086",), ("65536",), ("8631;id",), ("8631", "extra")],
    )
    def test_ipp_listener_rejects_invalid_arguments(self, args) -> None:
        result = _run("ipp_listener", *args)
        assert result.returncode == 1
        assert b"ipp_listener:" in result.stderr

    @pytest.mark.skipif(sys.platform != "linux", reason="requires Linux procfs")
    def test_ipp_listener_only_returns_verified_owner_families(self, tmp_path) -> None:
        executable = os.readlink("/proc/self/exe")
        sockets = tmp_path / "ss"
        sockets.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            '[ "$4" = "sport = :8631" ]\n'
            'case "$3" in\n'
            f"""-4) printf '%s\\n' 'LISTEN 0 128 0.0.0.0:8631 0.0.0.0:* users:(("ippeveprinter",pid={os.getpid()},fd=5))' ;;\n"""
            f"""-6) printf '%s\\n' 'LISTEN 0 128 [::]:8631 [::]:* users:(("other",pid={os.getpid()},fd=6),("ippeveprinter",pid=999999999,fd=7))' ;;\n"""
            "*) exit 1 ;;\n"
            "esac\n"
        )
        sockets.chmod(0o755)
        helper = tmp_path / "gadnet-priv.sh"
        helper.write_text(
            WRAPPER.read_text()
            .replace(
                "IPP_BIN=/usr/bin/ippeveprinter", f"IPP_BIN={shlex.quote(executable)}"
            )
            .replace("SS_BIN=/sbin/ss", f"SS_BIN={shlex.quote(str(sockets))}")
        )
        result = subprocess.run(
            ["sh", str(helper), "ipp_listener", "8631"],
            capture_output=True,
            timeout=10,
            check=True,
        )
        assert result.stdout == b"4\n"

    @pytest.mark.parametrize(
        "args",
        [
            (),
            ("nftables", "203.0.113.1", "extra"),
            ("unknown", "203.0.113.1"),
            ("iptables", "fe80::2%eth0"),
            ("nftables", "203.0.113.0/24"),
            ("nftables", "203.0.113.1;delete"),
        ],
    )
    def test_threat_ip_member_only_accepts_a_backend_and_single_address(
        self, args
    ) -> None:
        result = _run("threat_ip_member", *args)
        assert result.returncode == 1
        assert not result.stdout
        assert b"threat IP" in result.stderr or b"threat_ip_member:" in result.stderr

    @pytest.mark.parametrize("args", [(), ("bgp", "extra"), ("show running-config",)])
    def test_frr_status_rejects_non_catalogued_arguments(self, args) -> None:
        result = _run("frr_status", *args)
        assert result.returncode == 1
        assert b"frr_status:" in result.stderr


class TestPathValidation:
    def test_relative_path_rejected(self) -> None:
        result = _run("write", "etc/passwd", stdin=b"x")
        assert result.returncode == 1
        assert b"not absolute" in result.stderr

    def test_dotdot_segment_rejected(self) -> None:
        result = _run("write", "/etc/gadnet/../passwd", stdin=b"x")
        assert result.returncode == 1
        assert b"'..'" in result.stderr

    def test_path_outside_allowlist_rejected(self) -> None:
        result = _run("write", "/etc/passwd", stdin=b"x")
        assert result.returncode == 1
        assert b"not in allowed directories" in result.stderr

    def test_tmp_path_rejected_for_write(self) -> None:
        result = _run("write", "/tmp/owned", stdin=b"x")
        assert result.returncode == 1

    def test_empty_path_rejected(self) -> None:
        result = _run("write", "", stdin=b"x")
        assert result.returncode == 1
        assert b"empty" in result.stderr

    def test_symlink_target_refused(self, tmp_path: Path) -> None:
        link = tmp_path / "passwd_link"
        try:
            os.symlink("/etc/passwd", link)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted in this environment")
        result = _run("move", str(link), "/etc/gadnet/passwd")
        assert result.returncode == 1
        assert b"symlink" in result.stderr or b"not in" in result.stderr


class TestCopyVsMoveAsymmetry:

    def test_copy_from_var_tmp_rejected(self) -> None:
        result = _run("copy", "/var/tmp/staged.rules", "/etc/iptables/rules-save")
        assert result.returncode == 1
        assert b"not in allowed directories" in result.stderr

    def test_copy_from_tmp_rejected(self) -> None:
        result = _run("copy", "/tmp/staged.rules", "/etc/iptables/rules-save")
        assert result.returncode == 1
        assert b"not in allowed directories" in result.stderr

    def test_copy_from_run_rejected(self) -> None:
        result = _run("copy", "/run/staged.rules", "/etc/iptables/rules-save")
        assert result.returncode == 1
        assert b"not in allowed directories" in result.stderr

    def test_move_from_var_tmp_passes_validator(self, tmp_path: Path) -> None:
        result = _run(
            "move", "/var/tmp/does-not-exist.rules", "/etc/gadnet/does-not-exist.rules"
        )
        assert result.returncode != 0
        assert b"validate_move_source" not in result.stderr
        assert b"validate_path" not in result.stderr


class TestModeValidation:
    def test_unallowed_mode_rejected(self) -> None:
        result = _run("chmod", "4755", "/etc/gadnet/foo")
        assert result.returncode == 1
        assert b"allowed modes" in result.stderr

    def test_garbage_mode_rejected(self) -> None:
        result = _run("chmod", "rwxrwxrwx", "/etc/gadnet/foo")
        assert result.returncode == 1


class TestOwnerValidation:
    def test_unallowed_owner_rejected(self) -> None:
        result = _run("chown", "root:root", "/etc/gadnet/foo")
        assert result.returncode == 1
        assert b"allowed owners" in result.stderr

    def test_owner_field_missing_group_rejected(self) -> None:
        result = _run("chown", "gadnet", "/etc/gadnet/foo")
        assert result.returncode == 1


class TestKillValidation:
    def test_pid_one_rejected(self) -> None:
        result = _run("kill", "1")
        assert result.returncode == 1
        assert b"> 1" in result.stderr

    def test_non_numeric_pid_rejected(self) -> None:
        result = _run("kill", "abc")
        assert result.returncode == 1
        assert b"not numeric" in result.stderr

    def test_negative_pid_rejected(self) -> None:
        result = _run("kill", "-1")
        assert result.returncode == 1


class TestArgCount:
    def test_write_requires_exactly_one_arg(self) -> None:
        result = _run("write", "/etc/gadnet/a", "/etc/gadnet/b", stdin=b"x")
        assert result.returncode == 1

    def test_copy_requires_two_args(self) -> None:
        result = _run("copy", "/etc/gadnet/a")
        assert result.returncode == 1


class TestRemoveValidation:
    def test_remove_rejects_unallowed_path(self) -> None:
        result = _run("remove", "/etc/passwd")
        assert result.returncode == 1

    def test_remove_force_rejects_unallowed_path(self) -> None:
        result = _run("remove", "-f", "/etc/passwd")
        assert result.returncode == 1


class TestProtectedRootTree:

    SCRIPT = "/opt/gadnet/scripts/network/gadnet-wan-switch.sh"
    ROLE_FILE = "/etc/gadnet/network-interfaces.conf"

    @pytest.mark.parametrize(
        "args",
        [
            ("write", SCRIPT),
            ("write", "/opt/gadnet/scripts/lib/interface-roles.sh"),
            ("write", "/opt/gadnet/api/__init__.py"),
            ("write", "/opt/gadnet/venv/pyvenv.cfg"),
            ("write", ROLE_FILE),
            ("write", ROLE_FILE + ".tmp.4242"),
            ("write", "/etc/gadnet/wifi-control.conf"),
            ("write", "/etc/gadnet/ipv6-ce/dhcpcd.conf"),
            ("write", "/etc/gadnet/ipv6-ce/duid"),
            ("copy", "/etc/gadnet/x", SCRIPT),
            ("move", "/var/tmp/x", ROLE_FILE),
            ("move", SCRIPT, "/etc/gadnet/x"),
            ("chmod", "755", SCRIPT),
            ("chown", "gadnet:gadnet", ROLE_FILE),
            ("chown", "root:gadnet", "/opt/gadnet/scripts"),
            ("chown", "gadnet:gadnet", "/opt/gadnet/api"),
            ("chown", "gadnet:gadnet", "/opt/gadnet/venv"),
            ("remove", "-f", "/etc/gadnet/wifi-control.conf"),
            ("remove", SCRIPT),
        ],
    )
    def test_protected_path_refused(self, args: tuple[str, ...]) -> None:
        result = _run(*args, stdin=b"x")
        assert result.returncode == 1
        assert b"root-executed or root-sourced" in result.stderr

    @pytest.mark.parametrize(
        "args",
        [
            ("chown", "gadnet:gadnet", "-R", "/opt/gadnet"),
            ("chown", "root:gadnet", "-R", "/etc/gadnet"),
            ("chown", "gadnet:gadnet", "/opt/gadnet"),
            ("chown", "unbound:unbound", "/etc/gadnet"),
            ("chown", "gadnet:gadnet", "/opt/gadnet/scripts/.."),
        ],
    )
    def test_ancestor_never_leaves_root(self, args: tuple[str, ...]) -> None:
        result = _run(*args)
        assert result.returncode == 1
        assert b"holds /" in result.stderr or b"'..'" in result.stderr

    @pytest.mark.parametrize(
        "args",
        [
            ("chown", "root:gadnet", "/etc/gadnet"),
            ("chmod", "750", "/etc/gadnet"),
            ("chmod", "755", "/opt/gadnet"),
        ],
    )
    def test_ancestor_root_owner_and_mode_pass_the_guard(
        self, args: tuple[str, ...]
    ) -> None:
        result = _run(*args)
        assert b"refused" not in result.stderr
        assert b"holds" not in result.stderr

    def test_reading_a_protected_file_still_allowed(self) -> None:
        result = _run("read", self.ROLE_FILE)
        assert b"refused" not in result.stderr

    def test_move_source_must_be_a_regular_file(self, tmp_path: Path) -> None:
        result = _run("move", "/var/tmp/does-not-exist.conf", "/etc/gadnet/x.conf")
        assert result.returncode == 1
        assert b"not a regular file" in result.stderr

    def test_callers_targets_are_not_protected(self) -> None:
        for path in (
            "/etc/gadnet/system.conf",
            "/etc/gadnet/config.env",
            "/etc/gadnet/certs/server.pem",
            "/etc/gadnet/ca/ca-bundle.crt",
            "/var/lib/gadnet/pii_salt",
        ):
            result = _run("chmod", "640", path)
            assert b"refused" not in result.stderr, path
            assert b"holds" not in result.stderr, path

    def test_release_keys_are_protected(self) -> None:
        for path in (
            "/etc/gadnet/release-public-key-slhdsa.pem",
            "/etc/gadnet/release-keys/keyset.json",
            "/etc/gadnet-release-keys/release-public-key-slhdsa.pem",
            "/etc/gadnet-release-keys/keys/keyset.json",
        ):
            result = _run("chmod", "640", path)
            assert result.returncode != 0, path


class TestCanonicalisationDefeatsSymlinkChain:

    def test_symlinked_intermediate_dir_rejected(self, tmp_path: Path) -> None:
        sym = tmp_path / "sym_to_etc"
        try:
            os.symlink("/etc", sym)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted in this environment")
        target = sym / "passwd"
        result = _run("write", str(target), stdin=b"x")
        assert result.returncode == 1


class TestFallbackAuditPath:

    def test_fallback_log_path_is_stable(self) -> None:
        text = WRAPPER.read_text(encoding="utf-8", errors="replace")
        assert 'AUDIT_FALLBACK_LOG="/var/log/gadnet-priv-audit.log"' in text

    def test_logger_failure_path_exists(self) -> None:
        text = WRAPPER.read_text(encoding="utf-8", errors="replace")
        assert "_audit_fallback" in text
        assert (
            'logger -t "$LOG_TAG" -p auth.info -- "$*" 2>/dev/null || true' not in text
        )


_STUB_BODY = '#!/bin/sh\necho "STUB:$*"\nexit 0\n'


@pytest.fixture
def stub_path(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("ip", "hostapd_cli"):
        stub = bindir / name
        stub.write_bytes(_STUB_BODY.encode())
        stub.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bindir}{os.pathsep}{env.get('PATH', '')}"
    return env


def _run_env(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["sh", str(WRAPPER), *args],
        capture_output=True,
        timeout=10,
        check=False,
        env=env,
    )


class TestIpSubcommand:
    @pytest.mark.parametrize(
        "argv",
        [
            ("link", "show"),
            ("link", "show", "wlan0"),
            ("neigh", "show"),
            ("route", "show", "default"),
            ("-6", "neigh", "show"),
            ("-4", "addr", "show", "dev", "br-lan"),
            ("addr", "add", "192.168.1.1/24", "dev", "br-lan"),
            ("addr", "flush", "dev", "wlan0"),
            ("link", "set", "br-lan", "address", "aa:bb:cc:dd:ee:ff"),
            ("link", "add", "ifb0", "type", "ifb"),
            ("rule", "show"),
        ],
    )
    def test_caller_shapes_reach_ip_unchanged(
        self, stub_path: dict[str, str], argv: tuple[str, ...]
    ) -> None:
        result = _run_env(stub_path, "ip", *argv)
        assert result.returncode == 0, result.stderr
        assert result.stdout.decode().strip() == "STUB:" + " ".join(argv)

    @pytest.mark.parametrize(
        "argv",
        [
            (),
            ("netns", "exec", "x", "/bin/sh"),
            ("netns", "add", "x"),
            ("net", "exec", "x", "/bin/sh"),
            ("vrf", "exec", "x", "/bin/sh"),
            ("-n", "x", "link", "show"),
            ("-netns", "x", "link", "show"),
            ("-b", "/tmp/cmds"),
            ("-batch", "/tmp/cmds"),
            ("-force", "-batch", "/tmp/cmds"),
            ("-all", "netns", "exec", "/bin/sh"),
            ("-6", "-n", "x", "route", "show"),
            ("link", "set", "dev", "wlan0", "netns", "1"),
            ("link", "show", "exec"),
            ("n", "show"),
            ("a", "show"),
            ("-4",),
            ("link", "show", "wlan0\n-batch"),
        ],
    )
    def test_root_shell_shapes_are_refused_before_exec(
        self, stub_path: dict[str, str], argv: tuple[str, ...]
    ) -> None:
        result = _run_env(stub_path, "ip", *argv)
        assert result.returncode == 1, (argv, result.stdout)
        assert b"STUB:" not in result.stdout


class TestHostapdCliSubcommand:
    @pytest.mark.parametrize(
        "argv",
        [
            ("all_sta",),
            ("-i", "wlan0", "all_sta"),
            ("-i", "wlan0", "disassociate", "aa:bb:cc:dd:ee:ff"),
            ("-i", "wlan0", "disassociate", "AA:BB:CC:DD:EE:FF"),
            ("status",),
        ],
    )
    def test_caller_shapes_reach_hostapd_cli_unchanged(
        self, stub_path: dict[str, str], argv: tuple[str, ...]
    ) -> None:
        result = _run_env(stub_path, "hostapd_cli", *argv)
        assert result.returncode == 0, result.stderr
        assert result.stdout.decode().strip() == "STUB:" + " ".join(argv)

    @pytest.mark.parametrize(
        "argv",
        [
            (),
            ("-a", "/tmp/x"),
            ("-i", "wlan0", "-a", "/tmp/x"),
            ("-i", "-a", "all_sta"),
            ("-i", "wlan0/../x", "all_sta"),
            ("-i", "wlan0\n-a", "all_sta"),
            ("-i", "a" * 16, "all_sta"),
            ("-p", "/tmp", "all_sta"),
            ("-B", "-a", "/tmp/x"),
            ("all_sta", "extra"),
            ("disassociate", "aa:bb:cc:dd:ee"),
            ("disassociate", "aa:bb:cc:dd:ee:ff\n"),
            ("disassociate", "aa:bb:cc:dd:ee:ff", "x"),
            ("raw", "SET", "ctrl_interface", "/tmp"),
            ("set", "x", "y"),
        ],
    )
    def test_action_script_and_raw_shapes_are_refused(
        self, stub_path: dict[str, str], argv: tuple[str, ...]
    ) -> None:
        result = _run_env(stub_path, "hostapd_cli", *argv)
        assert result.returncode == 1, (argv, result.stdout)
        assert b"STUB:" not in result.stdout
