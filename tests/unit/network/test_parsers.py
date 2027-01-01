#!/usr/bin/env python3

from api.network.dns_filter.models import ListFormat
from api.network.dns_filter.parsers import (
    detect_format,
    normalize_domain,
    parse_hosts,
    parse_json,
    parse_rpz,
    parse_txt,
)

class TestNormalizeDomain:

    def test_valid_domain(self):
        assert normalize_domain("example.com") == "example.com"

    def test_uppercase_to_lowercase(self):
        assert normalize_domain("Example.COM") == "example.com"

    def test_strip_whitespace(self):
        assert normalize_domain("  example.com  ") == "example.com"

    def test_strip_trailing_dot(self):
        assert normalize_domain("example.com.") == "example.com"

    def test_strip_leading_dot(self):
        assert normalize_domain(".example.com") == "example.com"

    def test_empty_string(self):
        assert normalize_domain("") is None

    def test_none_input(self):
        assert normalize_domain(None) is None

    def test_too_long_domain(self):
        long_domain = "a" * 254 + ".com"
        assert normalize_domain(long_domain) is None

    def test_excluded_localhost(self):
        assert normalize_domain("localhost") is None

    def test_excluded_broadcasthost(self):
        assert normalize_domain("broadcasthost") is None

    def test_ip_address_rejected(self):
        assert normalize_domain("127.0.0.1") is None
        assert normalize_domain("0.0.0.0") is None

    def test_label_too_long(self):
        domain = "a" * 64 + ".com"
        assert normalize_domain(domain) is None

    def test_valid_subdomain(self):
        assert normalize_domain("sub.example.com") == "sub.example.com"

    def test_hyphen_in_label(self):
        assert normalize_domain("my-site.example.com") == "my-site.example.com"

    def test_numeric_label(self):
        assert normalize_domain("123.example.com") == "123.example.com"


class TestParseTxt:

    def test_basic_domains(self):
        content = "example.com\ntest.org\nfoo.bar"
        result = parse_txt(content)
        assert set(result) == {"example.com", "test.org", "foo.bar"}

    def test_skip_comments(self):
        content = "# comment\nexample.com\n; another comment\ntest.org"
        result = parse_txt(content)
        assert set(result) == {"example.com", "test.org"}

    def test_skip_empty_lines(self):
        content = "example.com\n\n\ntest.org\n"
        result = parse_txt(content)
        assert set(result) == {"example.com", "test.org"}

    def test_deduplication(self):
        content = "example.com\nexample.com\nexample.com"
        result = parse_txt(content)
        assert result == ["example.com"]

    def test_max_domains_limit(self):
        content = "\n".join(f"domain{i}.com" for i in range(100))
        result = parse_txt(content, max_domains=10)
        assert len(result) == 10

    def test_invalid_domains_skipped(self):
        content = "valid.com\n127.0.0.1\nlocalhost\ngood.org"
        result = parse_txt(content)
        assert set(result) == {"valid.com", "good.org"}

    def test_empty_content(self):
        assert parse_txt("") == []


class TestParseHosts:

    def test_basic_hosts_0000(self):
        content = "0.0.0.0 example.com\n0.0.0.0 test.org"
        result = parse_hosts(content)
        assert set(result) == {"example.com", "test.org"}

    def test_basic_hosts_127(self):
        content = "127.0.0.1 example.com\n127.0.0.1 test.org"
        result = parse_hosts(content)
        assert set(result) == {"example.com", "test.org"}

    def test_skip_comments(self):
        content = "# hosts file\n0.0.0.0 example.com\n# end"
        result = parse_hosts(content)
        assert result == ["example.com"]

    def test_inline_comment(self):
        content = "0.0.0.0 example.com # blocked"
        result = parse_hosts(content)
        assert result == ["example.com"]

    def test_skip_localhost_entries(self):
        content = "127.0.0.1 localhost\n0.0.0.0 example.com"
        result = parse_hosts(content)
        assert result == ["example.com"]

    def test_multiple_domains_per_line(self):
        content = "0.0.0.0 domain1.com domain2.com"
        result = parse_hosts(content)
        assert set(result) == {"domain1.com", "domain2.com"}

    def test_empty_content(self):
        assert parse_hosts("") == []

    def test_max_domains_limit(self):
        content = "\n".join(f"0.0.0.0 domain{i}.com" for i in range(100))
        result = parse_hosts(content, max_domains=5)
        assert len(result) == 5


class TestParseRpz:

    def test_basic_rpz_entries(self):
        content = """$TTL 300
@ IN SOA localhost. root.localhost. (1 3600 600 86400 300)
@ IN NS localhost.

example.com CNAME .
*.example.com CNAME .
test.org CNAME .
*.test.org CNAME .
"""
        result = parse_rpz(content)
        assert set(result) == {"example.com", "test.org"}

    def test_skip_soa_ns(self):
        content = "@ IN SOA localhost. root.localhost. (1 3600 600 86400 300)\n@ IN NS localhost.\nexample.com CNAME ."
        result = parse_rpz(content)
        assert result == ["example.com"]

    def test_skip_comments(self):
        content = "; comment\nexample.com CNAME ."
        result = parse_rpz(content)
        assert result == ["example.com"]

    def test_skip_ttl_directive(self):
        content = "$TTL 300\nexample.com CNAME ."
        result = parse_rpz(content)
        assert result == ["example.com"]

    def test_wildcard_dedup(self):
        content = "example.com CNAME .\n*.example.com CNAME ."
        result = parse_rpz(content)
        assert result == ["example.com"]

    def test_empty_content(self):
        assert parse_rpz("") == []

    def test_with_in_keyword(self):
        content = "example.com IN CNAME ."
        result = parse_rpz(content)
        assert result == ["example.com"]


class TestParseJson:

    def test_simple_array(self):
        content = '["example.com", "test.org"]'
        result = parse_json(content)
        assert set(result) == {"example.com", "test.org"}

    def test_object_with_domains_key(self):
        content = '{"domains": ["example.com", "test.org"]}'
        result = parse_json(content)
        assert set(result) == {"example.com", "test.org"}

    def test_object_with_blocklist_key(self):
        content = '{"blocklist": ["blocked.com"]}'
        result = parse_json(content)
        assert result == ["blocked.com"]

    def test_object_with_items(self):
        content = '{"items": [{"domain": "example.com"}, {"domain": "test.org"}]}'
        result = parse_json(content)
        assert set(result) == {"example.com", "test.org"}

    def test_invalid_json(self):
        assert parse_json("{invalid json") == []

    def test_empty_array(self):
        assert parse_json("[]") == []

    def test_max_domains_limit(self):
        domains = [f"domain{i}.com" for i in range(100)]
        import json

        content = json.dumps(domains)
        result = parse_json(content, max_domains=5)
        assert len(result) == 5

    def test_too_large_content(self):
        huge = '["' + "a" * (11 * 1024 * 1024) + '"]'
        result = parse_json(huge)
        assert result == []

    def test_unrecognized_structure(self):
        content = '{"unknown_key": "value"}'
        result = parse_json(content)
        assert result == []

    def test_mixed_types_in_array(self):
        content = '["example.com", 123, null, "test.org"]'
        result = parse_json(content)
        assert set(result) == {"example.com", "test.org"}


class TestDetectFormat:

    def test_detect_json_array(self):
        assert detect_format('["example.com"]') == ListFormat.JSON

    def test_detect_json_object(self):
        assert detect_format('{"domains": ["example.com"]}') == ListFormat.JSON

    def test_detect_rpz(self):
        content = "$TTL 300\n@ IN SOA localhost. root.localhost. (1 3600 600 86400 300)\nexample.com CNAME ."
        assert detect_format(content) == ListFormat.RPZ

    def test_detect_rpz_by_cname(self):
        content = "example.com CNAME .\n*.example.com CNAME ."
        assert detect_format(content) == ListFormat.RPZ

    def test_detect_hosts(self):
        content = "0.0.0.0 example.com\n0.0.0.0 test.org"
        assert detect_format(content) == ListFormat.HOSTS

    def test_detect_txt(self):
        content = "example.com\ntest.org\nfoo.bar"
        assert detect_format(content) == ListFormat.TXT

    def test_detect_empty(self):
        assert detect_format("") is None

    def test_detect_comments_only(self):
        assert detect_format("# comment\n; comment") is None
