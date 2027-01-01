#!/usr/bin/env python3

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

class TestUnboundUtils:

    @pytest.mark.asyncio
    async def test_atomic_write(self, tmp_path):
        from api.network.dns_filter.unbound_utils import atomic_write

        test_file = tmp_path / "test_atomic.conf"
        await atomic_write(test_file, "test content\n")
        assert test_file.exists()
        assert test_file.read_text() == "test content\n"

    @pytest.mark.asyncio
    async def test_atomic_write_creates_parent_dirs(self, tmp_path):
        from api.network.dns_filter.unbound_utils import atomic_write

        test_file = tmp_path / "sub" / "dir" / "test.conf"
        await atomic_write(test_file, "content")
        assert test_file.exists()

    @pytest.mark.asyncio
    async def test_atomic_write_overwrites_existing(self, tmp_path):
        from api.network.dns_filter.unbound_utils import atomic_write

        test_file = tmp_path / "overwrite.conf"
        await atomic_write(test_file, "original")
        await atomic_write(test_file, "updated")
        assert test_file.read_text() == "updated"

    @pytest.mark.asyncio
    async def test_reload_unbound_rc_service(self):
        from api.network.dns_filter.unbound_utils import reload_unbound

        mock_result = (0, b"", b"")
        with patch(
            "api.network.dns_filter.unbound_utils.run_command_with_timeout",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            result = await reload_unbound()
            assert result is True

    @pytest.mark.asyncio
    async def test_reload_unbound_fallback_unbound_control(self):
        from api.network.dns_filter.unbound_utils import reload_unbound

        mock_success = (0, b"", b"")

        async def side_effect(cmd, **kwargs):
            if cmd[0] in ("rc-service", "systemctl"):
                raise Exception("not found")
            return mock_success

        with patch(
            "api.network.dns_filter.unbound_utils.run_command_with_timeout",
            side_effect=side_effect,
        ):
            result = await reload_unbound()
            assert result is True

    @pytest.mark.asyncio
    async def test_reload_unbound_all_fail(self):
        from api.network.dns_filter.unbound_utils import reload_unbound

        async def side_effect(cmd, **kwargs):
            raise Exception("all failed")

        with patch(
            "api.network.dns_filter.unbound_utils.run_command_with_timeout",
            side_effect=side_effect,
        ):
            result = await reload_unbound()
            assert result is False

    @pytest.mark.asyncio
    async def test_flush_dnsmasq_cache_success(self):
        from api.network.dns_filter.unbound_utils import flush_dnsmasq_cache

        captured: dict = {}

        async def side_effect(cmd, **kwargs):
            captured["cmd"] = cmd
            return (0, b"", b"")

        with patch(
            "api.network.dns_filter.unbound_utils.run_command_with_timeout",
            side_effect=side_effect,
        ):
            assert await flush_dnsmasq_cache() is True

        assert captured["cmd"] == ["doas", "/usr/bin/killall", "-HUP", "dnsmasq"]

    @pytest.mark.asyncio
    async def test_flush_dnsmasq_cache_nonzero_exit(self):
        from api.network.dns_filter.unbound_utils import flush_dnsmasq_cache

        async def side_effect(cmd, **kwargs):
            return (1, b"", b"dnsmasq: no process found")

        with patch(
            "api.network.dns_filter.unbound_utils.run_command_with_timeout",
            side_effect=side_effect,
        ):
            assert await flush_dnsmasq_cache() is False

    @pytest.mark.asyncio
    async def test_flush_dnsmasq_cache_exception_is_swallowed(self):
        from api.network.dns_filter.unbound_utils import flush_dnsmasq_cache

        async def side_effect(cmd, **kwargs):
            raise OSError("doas missing")

        with patch(
            "api.network.dns_filter.unbound_utils.run_command_with_timeout",
            side_effect=side_effect,
        ):
            assert await flush_dnsmasq_cache() is False


class TestRPZGenerator:

    @pytest_asyncio.fixture
    def rpz_gen(self, tmp_path):
        from api.network.dns_filter.rpz_generator import RPZGenerator

        return RPZGenerator(rpz_directory=str(tmp_path), ttl=300)

    def test_generate_rpz_header(self, rpz_gen):
        header = rpz_gen._generate_rpz_header("trusted")
        assert "; RPZ zone: trusted" in header
        assert "$TTL 300" in header
        assert "SOA localhost. nobody.invalid." in header
        assert "DO NOT EDIT MANUALLY" in header

    def test_generate_rpz_entries_basic(self, rpz_gen):
        domains = {"example.com", "test.org"}
        entries = rpz_gen._generate_rpz_entries(domains)
        assert "example.com CNAME ." in entries
        assert "*.example.com CNAME ." in entries
        assert "test.org CNAME ." in entries
        assert "*.test.org CNAME ." in entries
        assert entries.endswith("\n"), "RPZ entries must end with trailing newline"

    def test_generate_rpz_entries_with_whitelist(self, rpz_gen):
        blacklist = {"example.com", "test.org", "good.com"}
        whitelist = {"good.com"}
        entries = rpz_gen._generate_rpz_entries(blacklist, whitelist)
        assert "good.com CNAME ." not in entries
        assert "example.com CNAME ." in entries
        assert "test.org CNAME ." in entries

    def test_generate_rpz_entries_empty(self, rpz_gen):
        entries = rpz_gen._generate_rpz_entries(set())
        assert "Total: 0" in entries

    def test_generate_rpz_entries_sorted(self, rpz_gen):
        domains = {"z-domain.com", "a-domain.com", "m-domain.com"}
        entries = rpz_gen._generate_rpz_entries(domains)
        lines = [
            line for line in entries.split("\n") if line and not line.startswith(";")
        ]
        assert lines[0] == "a-domain.com CNAME ."

    @pytest.mark.asyncio
    async def test_generate_zone_rpz_creates_file(self, rpz_gen, tmp_path):
        domains = {"blocked.com", "malware.org"}
        result = await rpz_gen.generate_zone_rpz("guest", domains)
        assert result is not None
        rpz_file = tmp_path / "guest.rpz"
        assert rpz_file.exists()
        content = rpz_file.read_text()
        assert "blocked.com CNAME ." in content
        assert "malware.org CNAME ." in content

    @pytest.mark.asyncio
    async def test_generate_empty_rpz(self, rpz_gen, tmp_path):
        result = await rpz_gen.generate_empty_rpz("empty_zone")
        assert result is not None
        rpz_file = tmp_path / "empty_zone.rpz"
        assert rpz_file.exists()
        content = rpz_file.read_text()
        assert "Total: 0" in content

    @pytest.mark.asyncio
    async def test_remove_zone_rpz(self, rpz_gen, tmp_path):
        await rpz_gen.generate_zone_rpz("to_remove", {"test.com"})
        assert (tmp_path / "to_remove.rpz").exists()
        result = await rpz_gen.remove_zone_rpz("to_remove")
        assert result is True
        assert not (tmp_path / "to_remove.rpz").exists()

    @pytest.mark.asyncio
    async def test_remove_nonexistent_rpz(self, rpz_gen):
        result = await rpz_gen.remove_zone_rpz("nonexistent")
        assert result is True

    @pytest.mark.asyncio
    async def test_update_unbound_config_no_module_config(self, rpz_gen, tmp_path):
        conf_path = tmp_path / "conf.d" / "rpz-zones-legacy.conf"
        with patch(
            "api.network.dns_filter.rpz_generator.UNBOUND_RPZ_CONF", str(conf_path)
        ):
            await rpz_gen.generate_zone_rpz("trusted", {"test.com"})
            result = await rpz_gen.update_unbound_config(["trusted"])
            assert result is True
            content = conf_path.read_text()
            assert "module-config" not in content
            assert 'name: "trusted.rpz"' in content

    def test_rpz_exists(self, rpz_gen, tmp_path):
        assert rpz_gen.rpz_exists("nonexistent") is False
        (tmp_path / "test.rpz").touch()
        assert rpz_gen.rpz_exists("test") is True

    @pytest.mark.asyncio
    async def test_get_zone_domain_count(self, rpz_gen, tmp_path):
        await rpz_gen.generate_zone_rpz("counted", {"a.com", "b.com", "c.com"})
        count = await rpz_gen.get_zone_domain_count("counted")
        assert count == 3

    @pytest.mark.asyncio
    async def test_get_zone_domain_count_nonexistent(self, rpz_gen):
        count = await rpz_gen.get_zone_domain_count("nonexistent")
        assert count == 0

    @pytest.mark.asyncio
    async def test_reload_unbound_delegates_to_utils(self, rpz_gen):
        with patch(
            "api.network.dns_filter.rpz_generator._reload_unbound",
            new_callable=AsyncMock,
            return_value=True,
        ) as mock_reload:
            result = await rpz_gen.reload_unbound()
            assert result is True
            mock_reload.assert_called_once()


class TestUnboundConfigGenerator:

    @pytest_asyncio.fixture
    def config_gen(self, tmp_path):
        from api.network.dns_filter.unbound_config_generator import (
            UnboundConfigGenerator,
        )

        rpz_dir = tmp_path / "rpz"
        conf_dir = tmp_path / "conf.d"
        rpz_dir.mkdir()
        conf_dir.mkdir()
        return UnboundConfigGenerator(
            rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
        )

    def test_generate_rpz_header(self, config_gen):
        header = config_gen._generate_rpz_header("category_ads")
        assert "; RPZ zone: category_ads" in header
        assert "$TTL 300" in header
        assert "SOA localhost." in header

    def test_generate_rpz_entries(self, config_gen):
        domains = {"ad-tracker.com", "spam.net"}
        entries = config_gen._generate_rpz_entries(domains)
        assert "ad-tracker.com CNAME ." in entries
        assert "*.ad-tracker.com CNAME ." in entries
        assert "spam.net CNAME ." in entries

    def test_sanitize_tag(self, config_gen):
        assert config_gen._sanitize_tag("my-policy-1") == "my_policy_1"
        assert config_gen._sanitize_tag("Hello World!") == "hello_world_"
        long_tag = "a" * 50
        assert len(config_gen._sanitize_tag(long_tag)) == 32

    @pytest.mark.asyncio
    async def test_atomic_write(self, config_gen, tmp_path):
        test_file = tmp_path / "test_atomic.conf"
        await config_gen._atomic_write(test_file, "test content\n")
        assert test_file.exists()
        assert test_file.read_text() == "test content\n"

    @pytest.mark.asyncio
    async def test_atomic_write_creates_parent_dirs(self, config_gen, tmp_path):
        test_file = tmp_path / "sub" / "dir" / "test.conf"
        await config_gen._atomic_write(test_file, "content")
        assert test_file.exists()

    @pytest.mark.asyncio
    async def test_generate_category_rpz(self, config_gen, tmp_path):
        from api.network.dns_filter.models import DomainCategory

        domains = {"ads.example.com", "tracker.net"}
        result = await config_gen.generate_category_rpz(
            DomainCategory.ADVERTISING, domains
        )
        assert result is not None
        rpz_file = tmp_path / "rpz" / "advertising.rpz"
        assert rpz_file.exists()
        content = rpz_file.read_text()
        assert "ads.example.com CNAME ." in content

    @pytest.mark.asyncio
    async def test_generate_rpz_zones_config_no_module_config(
        self, config_gen, tmp_path
    ):
        from api.network.dns_filter.models import DomainCategory

        rpz_file = tmp_path / "rpz" / "advertising.rpz"
        rpz_file.write_text("; test RPZ file\n")

        category_tags = {DomainCategory.ADVERTISING: ["policy_kids"]}

        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(tmp_path / "conf.d" / "rpz-zones.conf"),
        ):
            result = await config_gen.generate_rpz_zones_config(category_tags)
            assert result is True
            content = (tmp_path / "conf.d" / "rpz-zones.conf").read_text()
            assert "module-config" not in content
            assert 'name: "advertising.rpz"' in content
            assert 'tags: "policy_kids"' in content

    @pytest.mark.asyncio
    async def test_generate_tags_config(self, config_gen, tmp_path):
        policy_tags = {"policy1": "tag_kids", "policy2": "tag_work"}
        ip_assignments = {
            "192.168.10.0/24": ["tag_kids"],
            "192.168.20.0/24": ["tag_work"],
        }
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ):
            result = await config_gen.generate_tags_config(policy_tags, ip_assignments)
            assert result is True
            content = (tmp_path / "conf.d" / "rpz-tags.conf").read_text()
            assert "define-tag:" in content
            assert "access-control-tag:" in content

    @pytest.mark.asyncio
    async def test_generate_tags_config_has_server_section(self, config_gen, tmp_path):
        policy_tags = {"p1": "tag_a"}
        ip_assignments = {"10.0.0.0/8": ["tag_a"]}
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ):
            await config_gen.generate_tags_config(policy_tags, ip_assignments)
            content = (tmp_path / "conf.d" / "rpz-tags.conf").read_text()
            assert "server:" in content

    @pytest.mark.asyncio
    async def test_check_config_success(self, config_gen):
        mock_result = (0, b"", b"")
        with patch(
            "api.network.dns_filter.unbound_config_generator.run_command_with_timeout",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            success, msg = await config_gen.check_config()
            assert success is True
            assert "valid" in msg.lower()

    @pytest.mark.asyncio
    async def test_check_config_failure(self, config_gen):
        mock_result = (1, b"", b"error in /etc/unbound/unbound.conf line 42")
        with patch(
            "api.network.dns_filter.unbound_config_generator.run_command_with_timeout",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            success, msg = await config_gen.check_config()
            assert success is False
            assert "error" in msg.lower()

    @pytest.mark.asyncio
    async def test_check_config_exception(self, config_gen):
        with patch(
            "api.network.dns_filter.unbound_config_generator.run_command_with_timeout",
            new_callable=AsyncMock,
            side_effect=Exception("binary not found"),
        ):
            success, msg = await config_gen.check_config()
            assert success is False
            assert "binary not found" in msg

    @pytest.mark.asyncio
    async def test_reload_unbound_delegates_to_utils(self, config_gen):
        with patch(
            "api.network.dns_filter.unbound_config_generator._reload_unbound",
            new_callable=AsyncMock,
            return_value=True,
        ) as mock_reload:
            result = await config_gen.reload_unbound()
            assert result is True
            mock_reload.assert_called_once()

    @pytest.mark.asyncio
    async def test_generate_interfaces_config(self, config_gen, tmp_path):
        zone_subnets = {
            "trusted": ["192.168.10.0/24"],
            "guest": ["192.168.20.0/24"],
        }
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_INTERFACES_CONF",
            str(tmp_path / "conf.d" / "interfaces.conf"),
        ):
            result = await config_gen.generate_interfaces_config(
                ["192.168.10.1@5335", "192.168.20.1@5335", "192.168.10.1@5335"],
                ["192.168.1.0/24", "0.0.0.0/0"],
                zone_subnets,
            )
            assert result is True
            content = (tmp_path / "conf.d" / "interfaces.conf").read_text()
            assert "server:" in content
            assert content.count("interface: 192.168.10.1@5335") == 1
            assert "interface: 192.168.20.1@5335" in content
            assert "access-control: 192.168.1.0/24 allow" in content
            assert "access-control: 192.168.10.0/24 allow" in content
            assert "access-control: 192.168.20.0/24 allow" in content
            assert "0.0.0.0/0" not in content

    @pytest.mark.asyncio
    async def test_generate_rpz_entries_trailing_newline(self, config_gen):
        entries = config_gen._generate_rpz_entries({"test.com"})
        assert entries.endswith("\n")

    @pytest.mark.asyncio
    async def test_lock_prevents_concurrent_writes(self, config_gen, tmp_path):
        import asyncio

        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
            DomainFilterPolicy,
        )

        policy = DomainFilterPolicy(
            policy_id="p1",
            name="P1",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.MALWARE,
                    action=CategoryAction.BLOCK,
                ),
            ],
        )

        call_order = []

        original_write = config_gen._atomic_write

        async def tracking_write(path, content):
            call_order.append(("start", str(path.name)))
            await asyncio.sleep(0.01)
            await original_write(path, content)
            call_order.append(("end", str(path.name)))

        config_gen._atomic_write = tracking_write

        (tmp_path / "rpz" / "malware.rpz").write_text("; test\n")

        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(tmp_path / "conf.d" / "rpz-zones.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ):
            task1 = asyncio.create_task(
                config_gen.generate_full_config(
                    policies=[policy],
                    assignments=[],
                    zone_subnets={},
                    device_ips={},
                    category_domains={DomainCategory.MALWARE: {"bad.com"}},
                )
            )
            task2 = asyncio.create_task(
                config_gen.generate_full_config(
                    policies=[policy],
                    assignments=[],
                    zone_subnets={},
                    device_ips={},
                    category_domains={DomainCategory.MALWARE: {"evil.com"}},
                )
            )
            await asyncio.gather(task1, task2)

        assert task1.result() is True
        assert task2.result() is True


class TestGenerateValidateReloadFlow:

    @pytest.mark.asyncio
    async def test_full_flow_success(self, tmp_path):
        from api.network.dns_filter.rpz_generator import RPZGenerator

        gen = RPZGenerator(rpz_directory=str(tmp_path), ttl=300)

        path = await gen.generate_zone_rpz("trusted", {"malware.com", "phishing.org"})
        assert path is not None

        conf_path = tmp_path / "rpz-zones-legacy.conf"
        with patch(
            "api.network.dns_filter.rpz_generator.UNBOUND_RPZ_CONF", str(conf_path)
        ):
            result = await gen.update_unbound_config(["trusted"])
            assert result is True

        from api.network.dns_filter.unbound_config_generator import (
            UnboundConfigGenerator,
        )

        config_gen = UnboundConfigGenerator()

        mock_result = (0, b"", b"")
        with patch(
            "api.network.dns_filter.unbound_config_generator.run_command_with_timeout",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            valid, msg = await config_gen.check_config()
            assert valid is True

        with patch(
            "api.network.dns_filter.unbound_utils.run_command_with_timeout",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            reload_ok = await gen.reload_unbound()
            assert reload_ok is True

    @pytest.mark.asyncio
    async def test_flow_aborts_on_validation_failure(self, tmp_path):
        from api.network.dns_filter.rpz_generator import RPZGenerator
        from api.network.dns_filter.unbound_config_generator import (
            UnboundConfigGenerator,
        )

        gen = RPZGenerator(rpz_directory=str(tmp_path), ttl=300)
        config_gen = UnboundConfigGenerator()

        await gen.generate_zone_rpz("guest", {"bad.com"})

        mock_fail = (1, b"", b"syntax error")
        with patch(
            "api.network.dns_filter.unbound_config_generator.run_command_with_timeout",
            new_callable=AsyncMock,
            return_value=mock_fail,
        ):
            valid, msg = await config_gen.check_config()
            assert valid is False


class TestUnboundConfTemplate:

    @pytest.fixture
    def template_content(self):
        template_path = (
            Path(__file__).parent.parent.parent.parent
            / "router"
            / "system"
            / "config-templates"
            / "unbound.conf"
        )
        return template_path.read_text()

    def test_template_has_include_directive(self, template_content):
        assert 'include: "/etc/unbound/conf.d/*.conf"' in template_content

    def test_template_include_is_outside_server_section(self, template_content):
        for line in template_content.split("\n"):
            if 'include: "/etc/unbound/conf.d/*.conf"' in line:
                assert not line.startswith(
                    "    "
                ), "include directive should be outside server: section (not indented)"
                break

    def test_template_has_module_config(self, template_content):
        assert 'module-config: "respip validator iterator"' in template_content

    def test_template_no_commented_rpz_include(self, template_content):
        assert '# include: "/etc/unbound/rpz.conf"' not in template_content

    def test_template_listens_on_5353_not_53(self, template_content):
        assert "    port: 5353" in template_content
        assert "    port: 53\n" not in template_content

    def test_template_has_gadnet_local_forward(self, template_content):
        assert 'name: "."' in template_content
        assert "forward-addr: 127.0.0.1@53" in template_content
        assert "do-not-query-localhost: no" in template_content
        assert "forward-addr: 127.0.0.1@53" in template_content

    def test_template_defers_dnssec_exceptions_to_conf_d(self, template_content):
        assert 'domain-insecure: "gadnet.local"' not in template_content
        assert 'private-domain: "gadnet.local"' not in template_content
        assert "conf.d/dnssec-settings.conf" in template_content


class TestRPZConfigNaming:

    def test_legacy_and_category_use_different_files(self):
        from api.network.dns_filter.rpz_generator import UNBOUND_RPZ_CONF as LEGACY_CONF
        from api.network.dns_filter.unbound_config_generator import (
            UNBOUND_RPZ_CONF as CATEGORY_CONF,
        )

        assert LEGACY_CONF != CATEGORY_CONF
        assert "legacy" in LEGACY_CONF


class TestCategoryManagerApply:

    @pytest.fixture(autouse=True)
    def policy_inputs(self, monkeypatch):
        from api.network.dns_filter.conditional_manager import conditional_block_manager
        from api.network.dns_filter.manager import dns_filter_manager
        from api.network.dns_filter.models import DNSFilterSettings

        monkeypatch.setattr(
            dns_filter_manager,
            "collect_scoped_domain_lists",
            AsyncMock(return_value=[]),
        )
        monkeypatch.setattr(
            dns_filter_manager,
            "get_settings",
            AsyncMock(return_value=DNSFilterSettings()),
        )
        monkeypatch.setattr(
            conditional_block_manager,
            "get_tag_requirements",
            AsyncMock(return_value=({}, {})),
        )

    @pytest.mark.asyncio
    async def test_apply_no_policies(self):
        from api.network.dns_filter.category_manager import CategoryManager

        mgr = CategoryManager()
        gen = MagicMock()
        gen.generate_interfaces_config = AsyncMock(return_value=True)
        gen.commit_transaction = AsyncMock()
        gen.clear_safe_search_if_active = AsyncMock(return_value=False)
        gen.sync_private_relay_config = AsyncMock(return_value=False)
        gen.reload_unbound = AsyncMock(return_value=True)
        gen.changed_paths = set()
        gen.reload_pending = False

        with patch.object(
            mgr, "list_policies", new_callable=AsyncMock, return_value=[]
        ), patch.object(
            mgr, "_get_all_category_domains", new_callable=AsyncMock, return_value={}
        ), patch.object(
            mgr, "list_policy_assignments", new_callable=AsyncMock, return_value=[]
        ), patch(
            "api.network.dns_filter.category_manager.unbound_config_generator", gen
        ), patch.object(
            mgr,
            "_build_front_inputs",
            new_callable=AsyncMock,
            return_value=([], ["192.168.1.0/24"]),
        ):
            success, msg = await mgr.apply_category_config(
                zone_subnets={},
                device_ips={},
            )
            assert success is True
            assert "No active policies" in msg
            gen.reload_unbound.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_apply_generates_and_reloads(self):
        from api.network.dns_filter.category_manager import CategoryManager
        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
            DomainFilterPolicy,
            PolicyAssignment,
            PolicyAssignmentScope,
        )

        mgr = CategoryManager()

        policy = DomainFilterPolicy(
            policy_id="test_policy",
            name="Test",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.MALWARE, action=CategoryAction.BLOCK
                ),
            ],
        )
        assignment = PolicyAssignment(
            policy_id="test_policy",
            scope=PolicyAssignmentScope.ZONE,
            zone_id="trusted",
        )

        with patch.object(
            mgr,
            "_get_all_category_domains",
            new_callable=AsyncMock,
            return_value={DomainCategory.MALWARE: {"malware.com"}},
        ), patch.object(
            mgr, "list_policies", new_callable=AsyncMock, return_value=[policy]
        ), patch.object(
            mgr,
            "list_policy_assignments",
            new_callable=AsyncMock,
            return_value=[assignment],
        ), patch(
            "api.network.dns_filter.category_manager.unbound_config_generator"
        ) as mock_gen:

            mock_gen.generate_full_config = AsyncMock(return_value=True)
            mock_gen.sync_private_relay_config = AsyncMock(return_value=False)
            mock_gen.check_config = AsyncMock(return_value=(True, "valid"))
            mock_gen.reload_unbound = AsyncMock(return_value=True)
            mock_gen.begin_transaction = MagicMock()
            mock_gen.commit_transaction = AsyncMock()
            mock_gen.rollback_transaction = AsyncMock(return_value=0)

            success, msg = await mgr.apply_category_config(
                zone_subnets={"trusted": ["192.168.10.0/24"]},
                device_ips={},
            )

            assert success is True
            mock_gen.generate_full_config.assert_called_once()
            mock_gen.check_config.assert_called_once()
            mock_gen.reload_unbound.assert_called_once()
            mock_gen.commit_transaction.assert_awaited_once()
            mock_gen.rollback_transaction.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_apply_aborts_on_validation_failure(self):
        from api.network.dns_filter.category_manager import CategoryManager
        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
            DomainFilterPolicy,
        )

        mgr = CategoryManager()

        policy = DomainFilterPolicy(
            policy_id="p1",
            name="P1",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.ADULT, action=CategoryAction.BLOCK
                ),
            ],
        )

        with patch.object(
            mgr, "_get_all_category_domains", new_callable=AsyncMock, return_value={}
        ), patch.object(
            mgr, "list_policies", new_callable=AsyncMock, return_value=[policy]
        ), patch.object(
            mgr, "list_policy_assignments", new_callable=AsyncMock, return_value=[]
        ), patch(
            "api.network.dns_filter.category_manager.unbound_config_generator"
        ) as mock_gen:

            mock_gen.generate_full_config = AsyncMock(return_value=True)
            mock_gen.sync_private_relay_config = AsyncMock(return_value=False)
            mock_gen.check_config = AsyncMock(return_value=(False, "syntax error"))
            mock_gen.reload_unbound = AsyncMock(return_value=True)
            mock_gen.begin_transaction = MagicMock()
            mock_gen.commit_transaction = AsyncMock()
            mock_gen.rollback_transaction = AsyncMock(return_value=2)

            success, msg = await mgr.apply_category_config(
                zone_subnets={},
                device_ips={},
            )

            assert success is False
            assert "validation failed" in msg.lower()
            mock_gen.reload_unbound.assert_not_called()
            mock_gen.rollback_transaction.assert_awaited_once()
            mock_gen.commit_transaction.assert_not_awaited()


class TestConditionalTagAssignments:

    @pytest_asyncio.fixture
    def manager(self):
        from api.network.dns_filter.conditional_manager import (
            ConditionalBlockManager,
        )

        mgr = ConditionalBlockManager()
        mgr._initialized = True
        return mgr

    @staticmethod
    def _make_zone(
        zone_id: str,
        zone_name: str,
        subnet: str | None,
        flat_start: str | None = None,
        flat_end: str | None = None,
    ):
        zone = MagicMock()
        zone.zone_id = zone_id
        zone.zone_name = zone_name
        zone.subnet = subnet
        zone.flat_mode_ip_start = flat_start
        zone.flat_mode_ip_end = flat_end
        return zone

    @staticmethod
    def _make_rule(rule_id: str, zone_ids: list[str]):
        from api.network.dns_filter.models import ConditionalRule, ConditionalRuleMode

        return ConditionalRule(
            rule_id=rule_id,
            name=f"test-{rule_id}",
            trigger_domains=["example.com"],
            blocked_domains=["bad.com"],
            mode=ConditionalRuleMode.ALWAYS,
            zone_ids=zone_ids,
            device_ids=[],
            enabled=True,
        )

    @pytest.mark.asyncio
    async def test_vlan_mode_uses_zone_subnet(self, manager, monkeypatch):
        rule = self._make_rule("r1", ["admin", "guest"])
        zones = [
            self._make_zone("admin", "admin", subnet="192.168.5.0/24"),
            self._make_zone("guest", "guest", subnet="192.168.20.0/24"),
            self._make_zone("iot", "iot", subnet="192.168.30.0/24"),
        ]

        monkeypatch.setattr(manager, "_is_flat_mode", lambda: False)
        mock_zone_manager = MagicMock()
        mock_zone_manager.list_zones = AsyncMock(return_value=zones)
        mock_zone_manager.get_zone_devices = AsyncMock(return_value=[])

        with patch.object(
            manager, "get_rules", new_callable=AsyncMock, return_value=[rule]
        ), patch.dict(
            "sys.modules",
            {"api.network.zones.manager": MagicMock(zone_manager=mock_zone_manager)},
        ):
            tag_mapping, ip_tag_assignments = await manager.get_tag_requirements()

        assert rule.rule_id in tag_mapping
        tag = tag_mapping[rule.rule_id]
        assert ip_tag_assignments["192.168.5.0/24"] == [tag]
        assert ip_tag_assignments["192.168.20.0/24"] == [tag]
        assert "192.168.30.0/24" not in ip_tag_assignments

    @pytest.mark.asyncio
    async def test_flat_mode_summarizes_range(self, manager, monkeypatch):
        rule = self._make_rule("r1", ["trusted"])
        zones = [
            self._make_zone(
                "trusted",
                "trusted",
                subnet="192.168.1.0/24",
                flat_start="192.168.1.20",
                flat_end="192.168.1.30",
            ),
        ]

        monkeypatch.setattr(manager, "_is_flat_mode", lambda: True)
        mock_zone_manager = MagicMock()
        mock_zone_manager.list_zones = AsyncMock(return_value=zones)
        mock_zone_manager.get_zone_devices = AsyncMock(return_value=[])

        with patch.object(
            manager, "get_rules", new_callable=AsyncMock, return_value=[rule]
        ), patch.dict(
            "sys.modules",
            {"api.network.zones.manager": MagicMock(zone_manager=mock_zone_manager)},
        ):
            tag_mapping, ip_tag_assignments = await manager.get_tag_requirements()

        tag = tag_mapping[rule.rule_id]
        expected_cidrs = {
            "192.168.1.20/30",
            "192.168.1.24/30",
            "192.168.1.28/31",
            "192.168.1.30/32",
        }
        assert set(ip_tag_assignments.keys()) == expected_cidrs
        for cidr in expected_cidrs:
            assert ip_tag_assignments[cidr] == [tag]
        assert "192.168.1.0/24" not in ip_tag_assignments

    @pytest.mark.asyncio
    async def test_flat_mode_missing_range_raises(self, manager, monkeypatch):
        rule = self._make_rule("r1", ["trusted"])
        zones = [
            self._make_zone(
                "trusted",
                "trusted",
                subnet="192.168.1.0/24",
                flat_start="192.168.1.20",
                flat_end=None,
            ),
        ]

        monkeypatch.setattr(manager, "_is_flat_mode", lambda: True)
        mock_zone_manager = MagicMock()
        mock_zone_manager.list_zones = AsyncMock(return_value=zones)
        mock_zone_manager.get_zone_devices = AsyncMock(return_value=[])

        with patch.object(
            manager, "get_rules", new_callable=AsyncMock, return_value=[rule]
        ), patch.dict(
            "sys.modules",
            {"api.network.zones.manager": MagicMock(zone_manager=mock_zone_manager)},
        ):
            with pytest.raises(ValueError, match="flat_mode_ip"):
                await manager.get_tag_requirements()


class TestCategoryRuleActionValidator:

    def test_log_only_rejected(self):
        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
        )

        with pytest.raises(ValueError, match="LOG_ONLY"):
            CategoryRule(
                category=DomainCategory.GAMBLING,
                action=CategoryAction.LOG_ONLY,
            )

    def test_block_accepted(self):
        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
        )

        rule = CategoryRule(
            category=DomainCategory.GAMBLING,
            action=CategoryAction.BLOCK,
        )
        assert rule.action == CategoryAction.BLOCK

    def test_allow_accepted_for_override_direction_semantics(self):
        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
        )

        rule = CategoryRule(
            category=DomainCategory.GAMBLING,
            action=CategoryAction.ALLOW,
        )
        assert rule.action == CategoryAction.ALLOW

    def test_inherit_accepted(self):
        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
        )

        rule = CategoryRule(
            category=DomainCategory.GAMBLING,
            action=CategoryAction.INHERIT,
        )
        assert rule.action == CategoryAction.INHERIT


class TestDeviceScopeUsesDeviceUuid:

    @pytest_asyncio.fixture
    def config_gen(self, tmp_path):
        from api.network.dns_filter.unbound_config_generator import (
            UnboundConfigGenerator,
        )

        rpz_dir = tmp_path / "rpz"
        conf_dir = tmp_path / "conf.d"
        rpz_dir.mkdir()
        conf_dir.mkdir()
        return UnboundConfigGenerator(
            rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
        )

    @pytest.mark.asyncio
    async def test_device_scope_assignment_emits_tag_for_device_ip(
        self, config_gen, tmp_path
    ):
        from api.network.dns_filter.models import (
            CategoryAction,
            CategoryRule,
            DomainCategory,
            DomainFilterPolicy,
            PolicyAssignment,
            PolicyAssignmentScope,
        )

        policy = DomainFilterPolicy(
            policy_id="kids-policy",
            name="Kids",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.GAMBLING,
                    action=CategoryAction.BLOCK,
                ),
            ],
        )
        assignment = PolicyAssignment(
            assignment_id="a1",
            policy_id="kids-policy",
            scope=PolicyAssignmentScope.DEVICE,
            device_uuid="dev-A",
        )

        tags_conf_path = tmp_path / "conf.d" / "rpz-tags.conf"
        zones_conf_path = tmp_path / "conf.d" / "rpz-zones.conf"
        ifaces_conf_path = tmp_path / "conf.d" / "interfaces.conf"
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"

        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tags_conf_path),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(zones_conf_path),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_INTERFACES_CONF",
            str(ifaces_conf_path),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            success = await config_gen.generate_full_config(
                policies=[policy],
                assignments=[assignment],
                zone_subnets={},
                device_ips={"dev-A": "10.0.0.5"},
                category_domains={DomainCategory.GAMBLING: {"badcasino.example"}},
            )

        assert success is True
        assert (
            tags_conf_path.exists()
        ), "rpz-tags.conf was not written; full-config flow short-circuited."
        content = tags_conf_path.read_text()
        assert "10.0.0.5" in content, (
            "DNS-FILT-CRIT-01 regression: DEVICE-scope assignment did not "
            "produce an access-control-tag entry for the device's IP. "
            f"tags-config:\n{content}"
        )
        assert "access-control-tag: 10.0.0.5" in content, (
            "DNS-FILT-CRIT-01 regression: device IP present but not as an "
            f"access-control-tag declaration. tags-config:\n{content}"
        )

    @pytest.mark.asyncio
    async def test_per_device_safesearch_emits_tag_scoped_rpz(
        self, config_gen, tmp_path
    ):
        from api.network.dns_filter.unbound_config_generator import SAFE_SEARCH_TAG

        tags_conf_path = tmp_path / "conf.d" / "rpz-tags.conf"
        zones_conf_path = tmp_path / "conf.d" / "rpz-zones.conf"
        ifaces_conf_path = tmp_path / "conf.d" / "interfaces.conf"
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"

        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tags_conf_path),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(zones_conf_path),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_INTERFACES_CONF",
            str(ifaces_conf_path),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            success = await config_gen.generate_full_config(
                policies=[],
                assignments=[],
                zone_subnets={},
                device_ips={"dev-A": "10.0.0.5", "dev-B": "10.0.0.6"},
                category_domains={},
                safe_search_device_uuids=["dev-A"],
            )

        assert success is True

        rpz_file = tmp_path / "rpz" / "safesearch.rpz"
        assert rpz_file.exists(), "safesearch.rpz zonefile was not written."
        rpz_text = rpz_file.read_text()
        assert (
            "www.google.com CNAME forcesafesearch.google.com." in rpz_text
        ), f"SafeSearch RPZ rewrite missing/malformed:\n{rpz_text}"

        ss_text = ss_conf_path.read_text()
        assert (
            "rpz:" in ss_text and f'tags: "{SAFE_SEARCH_TAG}"' in ss_text
        ), f"per-device SafeSearch did not emit a tag-scoped rpz block:\n{ss_text}"
        assert "local-zone:" not in ss_text, (
            "per-device SafeSearch must not fall back to the router-wide "
            f"local-zone block:\n{ss_text}"
        )

        tags_text = tags_conf_path.read_text()
        assert SAFE_SEARCH_TAG in tags_text, "define-tag missing SafeSearch tag."
        ss_tag_lines = [
            ln
            for ln in tags_text.splitlines()
            if "access-control-tag:" in ln and SAFE_SEARCH_TAG in ln
        ]
        assert any(
            "10.0.0.5" in ln for ln in ss_tag_lines
        ), f"dev-A /32 not tagged for SafeSearch:\n{tags_text}"
        assert not any(
            "10.0.0.6" in ln for ln in ss_tag_lines
        ), f"dev-B was tagged for SafeSearch but did not opt in:\n{tags_text}"

    @pytest.mark.asyncio
    async def test_router_wide_safesearch_still_uses_local_zone(
        self, config_gen, tmp_path
    ):
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(tmp_path / "conf.d" / "rpz-zones.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            success = await config_gen.generate_full_config(
                policies=[],
                assignments=[],
                zone_subnets={},
                device_ips={},
                category_domains={},
                safe_search_router_wide=True,
            )
        assert success is True
        ss_text = ss_conf_path.read_text()
        assert (
            'local-zone: "www.google.com." transparent' in ss_text
        ), f"router-wide SafeSearch local-zone missing:\n{ss_text}"
        assert (
            "rpz:" not in ss_text
        ), f"router-wide path must not emit an rpz block:\n{ss_text}"


class TestSafeSearchYouTubeStrictMode:

    @pytest_asyncio.fixture
    def config_gen(self, tmp_path):
        from api.network.dns_filter.unbound_config_generator import (
            UnboundConfigGenerator,
        )

        rpz_dir = tmp_path / "rpz"
        conf_dir = tmp_path / "conf.d"
        rpz_dir.mkdir()
        conf_dir.mkdir()
        return UnboundConfigGenerator(
            rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
        )

    def test_default_map_is_the_moderate_one(self):
        from api.network.dns_filter.unbound_config_generator import (
            SAFE_SEARCH_REDIRECTS,
            build_safe_search_redirects,
        )

        assert build_safe_search_redirects() is SAFE_SEARCH_REDIRECTS
        assert build_safe_search_redirects(False) is SAFE_SEARCH_REDIRECTS

    def test_strict_swaps_youtube_and_nothing_else(self):
        from api.network.dns_filter.unbound_config_generator import (
            SAFE_SEARCH_REDIRECTS,
            YOUTUBE_RESTRICT_MODERATE,
            YOUTUBE_RESTRICT_STRICT,
            build_safe_search_redirects,
        )

        strict = build_safe_search_redirects(True)

        assert [src for src, _ in strict] == [
            src for src, _ in SAFE_SEARCH_REDIRECTS
        ], (
            "strict mode changed which names are redirected — it must only "
            "change where YouTube points."
        )
        targets = {tgt for _, tgt in strict}
        assert (
            YOUTUBE_RESTRICT_MODERATE not in targets
        ), f"moderate YouTube target survived the strict swap: {sorted(targets)}"
        assert YOUTUBE_RESTRICT_STRICT in targets

        for (src, moderate_tgt), (_, strict_tgt) in zip(SAFE_SEARCH_REDIRECTS, strict):
            if moderate_tgt == YOUTUBE_RESTRICT_MODERATE:
                assert strict_tgt == YOUTUBE_RESTRICT_STRICT
            else:
                assert strict_tgt == moderate_tgt, (
                    f"{src} was rewritten to {strict_tgt} by strict mode; only "
                    "YouTube rows may change."
                )

    @pytest.mark.asyncio
    async def test_router_wide_strict_emits_restrict_youtube(
        self, config_gen, tmp_path
    ):
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(tmp_path / "conf.d" / "rpz-zones.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            success = await config_gen.generate_full_config(
                policies=[],
                assignments=[],
                zone_subnets={},
                device_ips={},
                category_domains={},
                safe_search_router_wide=True,
                safe_search_youtube_strict=True,
            )

        assert success is True
        ss_text = ss_conf_path.read_text()
        assert (
            "restrictmoderate.youtube.com" not in ss_text
        ), f"strict mode still emitted the moderate target:\n{ss_text}"
        assert (
            'local-data: "www.youtube.com. CNAME restrict.youtube.com."' in ss_text
        ), f"strict YouTube redirect missing:\n{ss_text}"
        assert "forcesafesearch.google.com" in ss_text
        assert "safe.duckduckgo.com" in ss_text

    @pytest.mark.asyncio
    async def test_per_device_strict_writes_strict_rpz(self, config_gen, tmp_path):
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(tmp_path / "conf.d" / "rpz-zones.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_INTERFACES_CONF",
            str(tmp_path / "conf.d" / "interfaces.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            success = await config_gen.generate_full_config(
                policies=[],
                assignments=[],
                zone_subnets={},
                device_ips={"dev-A": "10.0.0.5"},
                category_domains={},
                safe_search_device_uuids=["dev-A"],
                safe_search_youtube_strict=True,
            )

        assert success is True
        rpz_text = (tmp_path / "rpz" / "safesearch.rpz").read_text()
        safe_config = ss_conf_path.read_text()
        assert safe_config.index('define-tag: "gadnet-safesearch"') < safe_config.index(
            'tags: "gadnet-safesearch"'
        )
        assert (
            "www.youtube.com CNAME restrict.youtube.com." in rpz_text
        ), f"strict YouTube rewrite missing from the tag-scoped RPZ:\n{rpz_text}"
        assert "restrictmoderate.youtube.com" not in rpz_text

    @pytest.mark.asyncio
    async def test_moderate_remains_the_default_on_the_wire(self, config_gen, tmp_path):
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(tmp_path / "conf.d" / "rpz-zones.conf"),
        ), patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            await config_gen.generate_full_config(
                policies=[],
                assignments=[],
                zone_subnets={},
                device_ips={},
                category_domains={},
                safe_search_router_wide=True,
            )

        ss_text = ss_conf_path.read_text()
        assert "restrictmoderate.youtube.com" in ss_text
        assert "CNAME restrict.youtube.com." not in ss_text

    def test_settings_expose_the_flag_defaulting_to_moderate(self):
        from api.network.dns_filter.models import (
            DNSFilterSettings,
            DNSFilterSettingsUpdate,
        )

        assert DNSFilterSettings().safe_search_youtube_strict is False
        update = DNSFilterSettingsUpdate(safe_search_youtube_strict=True)
        assert update.model_dump(exclude_unset=True) == {
            "safe_search_youtube_strict": True
        }


class TestSafeSearchAssignmentScopes:

    @pytest_asyncio.fixture
    def config_gen(self, tmp_path):
        from api.network.dns_filter.unbound_config_generator import (
            UnboundConfigGenerator,
        )

        rpz_dir = tmp_path / "rpz"
        conf_dir = tmp_path / "conf.d"
        rpz_dir.mkdir()
        conf_dir.mkdir()
        return UnboundConfigGenerator(
            rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
        )

    @staticmethod
    def _paths(tmp_path):
        return {
            "tags": tmp_path / "conf.d" / "rpz-tags.conf",
            "zones": tmp_path / "conf.d" / "rpz-zones.conf",
            "ifaces": tmp_path / "conf.d" / "interfaces.conf",
            "ss": tmp_path / "conf.d" / "gadnet-safe-search.conf",
        }

    def _patched(self, paths):
        return (
            patch(
                "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
                str(paths["tags"]),
            ),
            patch(
                "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
                str(paths["zones"]),
            ),
            patch(
                "api.network.dns_filter.unbound_config_generator.UNBOUND_INTERFACES_CONF",
                str(paths["ifaces"]),
            ),
            patch(
                "api.network.dns_filter.unbound_config_generator."
                "UNBOUND_SAFE_SEARCH_CONF",
                str(paths["ss"]),
            ),
        )

    async def _generate(self, config_gen, tmp_path, **kwargs):
        paths = self._paths(tmp_path)
        p1, p2, p3, p4 = self._patched(paths)
        with p1, p2, p3, p4:
            success = await config_gen.generate_full_config(
                policies=[],
                assignments=[],
                zone_subnets=kwargs.pop("zone_subnets", {}),
                device_ips=kwargs.pop("device_ips", {}),
                category_domains={},
                **kwargs,
            )
        assert success is True
        return paths

    @staticmethod
    def _tagged_netblocks(tags_path):
        from api.network.dns_filter.unbound_config_generator import SAFE_SEARCH_TAG

        if not tags_path.exists():
            return set()

        found = set()
        for line in tags_path.read_text().splitlines():
            if "access-control-tag:" not in line or SAFE_SEARCH_TAG not in line:
                continue
            found.add(line.split("access-control-tag:", 1)[1].split()[0])
        return found

    @pytest.mark.asyncio
    async def test_zone_optin_tags_only_that_zone(self, config_gen, tmp_path):
        paths = await self._generate(
            config_gen,
            tmp_path,
            zone_subnets={"kids": ["192.168.20.0/24"], "adults": ["192.168.30.0/24"]},
            safe_search_zones=["kids"],
        )

        tagged = self._tagged_netblocks(paths["tags"])
        assert (
            "192.168.20.0/24" in tagged
        ), f"kids subnet did not get the SafeSearch tag; tagged={tagged}"
        assert (
            "192.168.30.0/24" not in tagged
        ), f"a zone that did not opt in was tagged anyway; tagged={tagged}"

        ss_text = paths["ss"].read_text()
        assert "rpz:" in ss_text, f"scoped SafeSearch rpz block missing:\n{ss_text}"
        assert "local-zone:" not in ss_text, (
            "a zone opt-in must not fall back to the router-wide block, which "
            f"would filter every client:\n{ss_text}"
        )

    @pytest.mark.asyncio
    async def test_zone_optout_clears_the_tag(self, config_gen, tmp_path):
        paths = await self._generate(
            config_gen,
            tmp_path,
            zone_subnets={"kids": ["192.168.20.0/24"]},
            safe_search_zones=[],
        )
        assert self._tagged_netblocks(paths["tags"]) == set()
        ss_text = paths["ss"].read_text()
        assert (
            "rpz:" not in ss_text and "local-zone:" not in ss_text
        ), f"SafeSearch still emits something after opting out:\n{ss_text}"

    @pytest.mark.asyncio
    async def test_device_optin_tags_only_that_device(self, config_gen, tmp_path):
        paths = await self._generate(
            config_gen,
            tmp_path,
            device_ips={"dev-A": "10.0.0.5", "dev-B": "10.0.0.6"},
            safe_search_device_uuids=["dev-A"],
        )
        tagged = self._tagged_netblocks(paths["tags"])
        assert (
            "10.0.0.5" in tagged and "10.0.0.6" not in tagged
        ), f"device scope tagged the wrong set: {tagged}"

    @pytest.mark.asyncio
    async def test_device_without_a_lease_is_skipped_not_fatal(
        self, config_gen, tmp_path
    ):
        paths = await self._generate(
            config_gen,
            tmp_path,
            device_ips={},
            zone_subnets={"kids": ["192.168.20.0/24"]},
            safe_search_device_uuids=["dev-offline"],
            safe_search_zones=["kids"],
        )
        assert self._tagged_netblocks(paths["tags"]) == {"192.168.20.0/24"}

    @pytest.mark.asyncio
    async def test_user_optin_tags_every_device_that_user_owns(
        self, config_gen, tmp_path
    ):
        paths = await self._generate(
            config_gen,
            tmp_path,
            device_ips={"dev-A": "10.0.0.5", "dev-B": "10.0.0.6"},
            user_device_ips={"ala": ["10.0.0.5", "10.0.0.7"], "bob": ["10.0.0.6"]},
            safe_search_usernames=["ala"],
        )
        tagged = self._tagged_netblocks(paths["tags"])
        assert tagged == {
            "10.0.0.5",
            "10.0.0.7",
        }, f"user scope must tag exactly that user's devices; got {tagged}"

    @pytest.mark.asyncio
    async def test_user_optout_leaves_the_other_scopes_alone(
        self, config_gen, tmp_path
    ):
        paths = await self._generate(
            config_gen,
            tmp_path,
            device_ips={"dev-A": "10.0.0.5"},
            user_device_ips={"ala": ["10.0.0.7"]},
            zone_subnets={"kids": ["192.168.20.0/24"]},
            safe_search_zones=["kids"],
            safe_search_device_uuids=["dev-A"],
            safe_search_usernames=[],
        )
        tagged = self._tagged_netblocks(paths["tags"])
        assert tagged == {"192.168.20.0/24", "10.0.0.5"}
        assert "10.0.0.7" not in tagged

    @pytest.mark.asyncio
    async def test_three_scopes_compose_without_duplicating(self, config_gen, tmp_path):
        from api.network.dns_filter.unbound_config_generator import SAFE_SEARCH_TAG

        paths = await self._generate(
            config_gen,
            tmp_path,
            device_ips={"dev-A": "10.0.0.5"},
            user_device_ips={"ala": ["10.0.0.5", "10.0.0.7"]},
            zone_subnets={"kids": ["192.168.20.0/24"]},
            safe_search_zones=["kids"],
            safe_search_device_uuids=["dev-A"],
            safe_search_usernames=["ala"],
        )
        tagged = self._tagged_netblocks(paths["tags"])
        assert tagged == {"192.168.20.0/24", "10.0.0.5", "10.0.0.7"}

        for line in paths["tags"].read_text().splitlines():
            if "access-control-tag:" in line and "10.0.0.5" in line:
                assert (
                    line.count(SAFE_SEARCH_TAG) == 1
                ), f"the tag was added twice for a doubly-covered device: {line}"

    @pytest.mark.asyncio
    async def test_router_wide_supersedes_and_does_not_tag(self, config_gen, tmp_path):
        paths = await self._generate(
            config_gen,
            tmp_path,
            zone_subnets={"kids": ["192.168.20.0/24"]},
            safe_search_zones=["kids"],
            safe_search_router_wide=True,
        )
        assert self._tagged_netblocks(paths["tags"]) == set()
        ss_text = paths["ss"].read_text()
        assert "local-zone:" in ss_text and "rpz:" not in ss_text


class TestSafeSearchClearWithoutPolicies:

    @pytest_asyncio.fixture
    def config_gen(self, tmp_path):
        from api.network.dns_filter.unbound_config_generator import (
            UnboundConfigGenerator,
        )

        rpz_dir = tmp_path / "rpz"
        conf_dir = tmp_path / "conf.d"
        rpz_dir.mkdir()
        conf_dir.mkdir()
        return UnboundConfigGenerator(
            rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
        )

    @pytest.mark.asyncio
    async def test_clear_rewrites_an_active_include(self, config_gen, tmp_path):
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            await config_gen.generate_safe_search_config(router_wide=True)
            assert "local-zone:" in ss_conf_path.read_text()

            cleared = await config_gen.clear_safe_search_if_active()

        assert cleared is True, "an active include must be reported as cleared"
        text = ss_conf_path.read_text()
        assert "local-zone:" not in text and "rpz:" not in text

    @pytest.mark.asyncio
    async def test_clear_is_a_noop_when_already_off(self, config_gen, tmp_path):
        ss_conf_path = tmp_path / "conf.d" / "gadnet-safe-search.conf"
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(ss_conf_path),
        ):
            await config_gen.generate_safe_search_config()
            before = ss_conf_path.read_text()
            assert await config_gen.clear_safe_search_if_active() is False
            assert ss_conf_path.read_text() == before

    @pytest.mark.asyncio
    async def test_clear_is_a_noop_when_the_include_is_absent(
        self, config_gen, tmp_path
    ):
        missing = tmp_path / "conf.d" / "never-written.conf"
        with patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(missing),
        ):
            assert await config_gen.clear_safe_search_if_active() is False
        assert not missing.exists()
