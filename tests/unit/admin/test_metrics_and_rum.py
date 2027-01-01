from __future__ import annotations

import pytest
from prometheus_client.exposition import generate_latest

from api.monitoring import metrics


def _exposition_text() -> str:
    return generate_latest(metrics.registry).decode("utf-8")


class TestMetricsRegistry:
    def test_request_duration_histogram_registered(self):
        text = _exposition_text()
        assert "gadnet_http_request_duration_seconds" in text

    def test_subprocess_histogram_registered(self):
        text = _exposition_text()
        assert "gadnet_subprocess_seconds" in text

    def test_sse_active_connections_gauge_registered(self):
        text = _exposition_text()
        assert "gadnet_sse_active_connections" in text

    def test_client_perf_histogram_registered(self):
        text = _exposition_text()
        assert "gadnet_client_perf_seconds" in text


class TestTimeSubprocess:
    def test_records_a_sample(self):
        before = _series_count("gadnet_subprocess_seconds_count", 'tool="iptables"')
        with metrics.time_subprocess(tool="iptables"):
            pass
        after = _series_count("gadnet_subprocess_seconds_count", 'tool="iptables"')
        assert after == before + 1

    def test_records_even_on_exception(self):
        before = _series_count("gadnet_subprocess_seconds_count", 'tool="ip_neigh"')
        with pytest.raises(RuntimeError):
            with metrics.time_subprocess(tool="ip_neigh"):
                raise RuntimeError("boom")
        after = _series_count("gadnet_subprocess_seconds_count", 'tool="ip_neigh"')
        assert after == before + 1


def _series_count(metric_name: str, label_filter: str) -> int:
    text = _exposition_text()
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        if line.startswith(metric_name) and label_filter in line:
            try:
                return int(float(line.rsplit(" ", 1)[1]))
            except (ValueError, IndexError):
                return 0
    return 0


class TestRUMNormaliseFn:
    def setup_method(self):
        from api.admin.routes import rum

        self.normalise = rum._normalise_page
        self.looks_like_id = rum._looks_like_id

    def test_strips_query_and_fragment(self):
        assert self.normalise("/admin/devices?filter=foo#bar") == "/admin/devices"

    def test_collapses_numeric_id(self):
        assert (
            self.normalise("/admin/devices/12345/details")
            == "/admin/devices/{id}/details"
        )

    def test_collapses_uuid_like(self):
        page = "/admin/devices/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/edit"
        assert self.normalise(page) == "/admin/devices/{id}/edit"

    def test_keeps_normal_words(self):
        assert self.normalise("/admin/firewall/rules") == "/admin/firewall/rules"

    def test_handles_empty(self):
        assert self.normalise("") == "<unknown>"


class TestRUMAllowlist:
    def test_allowed_metrics_contains_canonical_names(self):
        from api.admin.routes import rum

        assert "time_to_first_byte" in rum._ALLOWED_METRICS
        assert "time_to_data_ready" in rum._ALLOWED_METRICS
        assert "time_to_interactive" in rum._ALLOWED_METRICS
