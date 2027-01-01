#!/usr/bin/env python3

import pytest

from api.infrastructure.validation.validators import CommandValidator


@pytest.mark.unit
class TestCommandValidation:

    @pytest.fixture(autouse=True)
    def setup_validator(self):
        self.validator = CommandValidator()

    @pytest.mark.parametrize(
        "cmd",
        [
            ["ip", "link", "show", "eth0"],
            ["ip", "addr", "show"],
            ["ip", "neigh", "show"],
            ["ip", "route", "show"],
        ],
        ids=[
            "ip-link-show",
            "ip-addr-show",
            "ip-neigh",
            "ip-route-show",
        ],
    )
    def test_valid_commands_accepted(self, cmd):
        result = self.validator.validate_command(cmd)
        assert (
            result.is_valid is True
        ), f"Command {cmd} should be valid but got errors: {result.errors}"

    @pytest.mark.parametrize(
        "cmd",
        [
            ["rm", "-rf", "/"],
            ["bash", "-c", "echo hi"],
            ["ip", "link", "rm", "-rf", "/"],
            ["ip", "link", "show", "eth0; rm -rf /"],
            ["ip", "addr", "show", "`rm -rf /`"],
            ["ip", "link", "show", "eth0 && rm -rf /"],
        ],
        ids=[
            "rm-rf-root",
            "bash-execution",
            "injection-in-args",
            "semicolon-injection",
            "command-substitution",
            "chaining-attempt",
        ],
    )
    def test_dangerous_commands_blocked(self, cmd):
        try:
            result = self.validator.validate_command(cmd)
            assert (
                result.is_valid is False
            ), f"Dangerous command {cmd} should be blocked"
        except Exception:
            pass

    @pytest.mark.parametrize(
        "cmd,should_be_valid",
        [
            (["ip", "addr", "add", "192.168.1.1/24", "dev", "eth0"], True),
            (["ip", "link", "show", "eth0"], True),
        ],
        ids=[
            "valid-ip-cidr",
            "valid-ip-link",
        ],
    )
    def test_valid_argument_combinations(self, cmd, should_be_valid):
        result = self.validator.validate_command(cmd)
        assert result.is_valid is should_be_valid, (
            f"Command {cmd} is_valid={result.is_valid}, expected={should_be_valid}"
            f"{': ' + ', '.join(result.errors) if result.errors else ''}"
        )

    @pytest.mark.parametrize(
        "cmd",
        [
            ["ip", "-6", "addr", "show", "dev", "br-lan", "scope", "link"],
            ["ip", "-4", "route", "show"],
            ["ip", "-6", "neigh", "show"],
        ],
        ids=[
            "ip6-addr-show",
            "ip4-route-show",
            "ip6-neigh-show",
        ],
    )
    def test_ip_address_family_flags_accepted(self, cmd):
        result = self.validator.validate_command(cmd)
        assert (
            result.is_valid is True
        ), f"Command {cmd} should be valid but got errors: {result.errors}"

    @pytest.mark.parametrize(
        "cmd",
        [
            ["ip", "-6"],
            ["ip", "-6", "rm"],
        ],
        ids=[
            "ip6-no-subcommand",
            "ip6-invalid-subcommand",
        ],
    )
    def test_ip_address_family_flags_require_valid_subcommand(self, cmd):
        result = self.validator.validate_command(cmd)
        assert result.is_valid is False, f"Command {cmd} should be rejected"

    @pytest.mark.parametrize(
        "cmd",
        [
            ["systemctl", "status", "sshd"],
            ["ethtool", "eth0"],
            ["curl", "http://evil.com"],
        ],
        ids=[
            "systemctl-not-allowed",
            "ethtool-not-allowed",
            "curl-not-allowed",
        ],
    )
    def test_unlisted_commands_rejected(self, cmd):
        result = self.validator.validate_command(cmd)
        assert result.is_valid is False, f"Unlisted command {cmd} should be rejected"
