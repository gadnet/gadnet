from api.network.dns_filter.dns_query_monitor import _QUERY_PATTERN


class TestQueryPatternDnsmasqIPv4:

    def test_matches_a_record(self):
        line = (
            "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 "
            "query[A] example.com from 192.168.1.4"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("rtype") == "A"
        assert m.group("domain") == "example.com"
        assert m.group("src") == "192.168.1.4"

    def test_matches_aaaa_record(self):
        line = (
            "May 17 13:19:57 dnsmasq[1]: 1 10.0.0.5/12345 "
            "query[AAAA] example.com from 10.0.0.5"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("rtype") == "AAAA"
        assert m.group("domain") == "example.com"
        assert m.group("src") == "10.0.0.5"

    def test_matches_https_record(self):
        line = (
            "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 "
            "query[HTTPS] mbank.pl from 192.168.1.4"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("rtype") == "HTTPS"
        assert m.group("domain") == "mbank.pl"

    def test_matches_subdomain(self):
        line = (
            "May 17 13:19:57 dnsmasq[1]: 1 192.168.1.10/53 "
            "query[A] sub.deep.example.com from 192.168.1.10"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("domain") == "sub.deep.example.com"

    def test_matches_idn_punycode(self):
        line = (
            "May 17 13:19:57 dnsmasq[1]: 1 192.168.1.10/53 "
            "query[A] xn--bcher-kva.example from 192.168.1.10"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("domain") == "xn--bcher-kva.example"

    def test_matches_trailing_dot_optional(self):
        line = (
            "May 17 13:19:57 dnsmasq[1]: 1 192.168.1.10/53 "
            "query[A] example.com. from 192.168.1.10"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("domain") == "example.com"


class TestQueryPatternDnsmasqIPv6:

    def test_matches_global_ipv6(self):
        line = (
            "May 17 13:19:57 dnsmasq[1]: 5 2001:db8::1/53472 "
            "query[AAAA] example.com from 2001:db8::1"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("src") == "2001:db8::1"

    def test_matches_link_local_with_zone_id(self):
        line = (
            "May 17 13:19:57 dnsmasq[1]: 5 fe80::1234%br-lan/53472 "
            "query[AAAA] example.com from fe80::1234%br-lan"
        )
        m = _QUERY_PATTERN.search(line)
        assert m is not None
        assert m.group("src") == "fe80::1234%br-lan"


class TestQueryPatternNonMatches:

    def test_does_not_match_forwarded_line(self):
        line = (
            "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 "
            "forwarded mbank.pl to 127.0.0.1#5353"
        )
        assert _QUERY_PATTERN.search(line) is None

    def test_does_not_match_reply_line(self):
        line = (
            "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 "
            "reply mbank.pl is 193.41.230.87"
        )
        assert _QUERY_PATTERN.search(line) is None

    def test_does_not_match_cached_line(self):
        line = (
            "May 17 13:19:57 dnsmasq[9803]: 633 192.168.1.4/55543 "
            "cached wp.pl is NXDOMAIN"
        )
        assert _QUERY_PATTERN.search(line) is None

    def test_does_not_match_dhcp_line(self):
        line = (
            "May 17 13:19:57 dnsmasq-dhcp[1]: "
            "DHCPACK(br-lan) 192.168.1.4 aa:bb:cc:dd:ee:ff"
        )
        assert _QUERY_PATTERN.search(line) is None

    def test_does_not_match_startup_banner(self):
        line = "May 17 13:19:57 dnsmasq[1]: started, version 2.90 cachesize 150"
        assert _QUERY_PATTERN.search(line) is None

    def test_does_not_match_unknown_record_type(self):
        line = (
            "May 17 13:19:57 dnsmasq[1]: 1 192.168.1.10/53 "
            "query[NOTAREALTYPE] example.com from 192.168.1.10"
        )
        assert _QUERY_PATTERN.search(line) is None


class TestReadNewLinesPermissionDenied:

    def test_permission_error_logs_once_then_debounces(self, monkeypatch, caplog):
        import builtins
        import logging

        from api.network.dns_filter.dns_query_monitor import DNSQueryMonitor

        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if str(path).endswith("dnsmasq.log"):
                raise PermissionError(13, "Permission denied", str(path))
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", fake_open)

        monitor = DNSQueryMonitor(log_path="/var/log/dnsmasq.log")
        with caplog.at_level(logging.ERROR):
            assert monitor._read_new_lines("/var/log/dnsmasq.log", 0) is None
            assert monitor._read_new_lines("/var/log/dnsmasq.log", 0) is None
            assert monitor._read_new_lines("/var/log/dnsmasq.log", 0) is None

        eacces_records = [
            r for r in caplog.records if "not readable by the gadnet" in r.message
        ]
        assert len(eacces_records) == 1, (
            "PermissionError on dnsmasq.log must emit exactly one ERROR per "
            f"monitor instance (got {len(eacces_records)})"
        )
        assert monitor._eacces_warned is True

    def test_successful_read_clears_debounce_flag(self, tmp_path):
        from api.network.dns_filter.dns_query_monitor import DNSQueryMonitor

        log = tmp_path / "dnsmasq.log"
        log.write_text(
            "May 17 13:19:57 dnsmasq[1]: 1 192.168.1.4/53 "
            "query[A] example.com from 192.168.1.4\n"
        )

        monitor = DNSQueryMonitor(log_path=str(log))
        monitor._eacces_warned = True

        result = monitor._read_new_lines(str(log), 0)
        assert result is not None
        new_position, lines = result
        assert lines and "query[A]" in lines[0]
        assert monitor._eacces_warned is False, (
            "Successful read must clear the debounce flag so a later "
            "regression re-warns instead of staying silent"
        )

    def test_file_not_found_returns_none_without_logging(self, tmp_path, caplog):
        import logging

        from api.network.dns_filter.dns_query_monitor import DNSQueryMonitor

        missing = tmp_path / "never-existed.log"
        monitor = DNSQueryMonitor(log_path=str(missing))

        with caplog.at_level(logging.WARNING):
            assert monitor._read_new_lines(str(missing), 0) is None

        assert not any("dnsmasq" in r.message for r in caplog.records), (
            "FileNotFoundError is handled by the existence-check arm of the "
            "monitor loop; _read_new_lines must stay silent for this case"
        )
