from __future__ import annotations


def test_anomaly_metrics_response_model_matches_route_shape():
    from api.admin.dashboards.anomaly import AnomalyMetricsResponse, anomaly_router

    payload = {
        "timestamp": "2026-06-21T00:00:00+00:00",
        "cpu_usage_anomaly": 0.0,
        "memory_usage_anomaly": 0.1,
        "network_traffic_anomaly": 0.2,
        "connection_count_anomaly": 0.3,
        "security_events_anomaly": 0.4,
    }
    model = AnomalyMetricsResponse(**payload)
    assert model.model_dump() == payload

    route = next(
        r
        for r in anomaly_router.routes
        if getattr(r, "path", "").endswith("/metrics/current")
    )
    assert route.response_model is AnomalyMetricsResponse
