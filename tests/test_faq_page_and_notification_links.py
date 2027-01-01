import pytest

from api.detection.models import PushProtectionRule
from api.infrastructure.notifications.dispatch import enqueue_push, safe_click_path
from api.routes import faq


class TestTopicResolution:
    def test_shipped_topics_resolve(self):
        topics = faq.available_topics()
        assert "fraud-alert" in topics
        assert "system-update" in topics

    def test_front_matter_is_parsed(self):
        summary = faq._topic_summary("fraud-alert")
        assert summary is not None
        assert summary["severity"] == "critical"
        assert summary["title"]
        assert summary["summary"]

    def test_unknown_topic_has_no_file(self):
        assert faq._topic_file("no-such-topic") is None

    @pytest.mark.parametrize(
        "slug",
        [
            "../../etc/passwd",
            "../fraud-alert",
            "/etc/passwd",
            "fraud alert",
            "Fraud-Alert",
            "-leading-dash",
            "",
        ],
    )
    def test_traversal_and_malformed_slugs_are_refused(self, slug):
        assert faq._topic_file(slug) is None

    def test_index_is_not_offered_as_a_topic(self):
        assert "index" not in faq.available_topics()

    def test_unknown_severity_falls_back_rather_than_reaching_the_class_attribute(self):
        assert faq._DEFAULT_SEVERITY in faq._SEVERITIES


class TestClickTargetValidation:
    @pytest.mark.parametrize(
        "url",
        [
            "/faq",
            "/faq/fraud-alert",
            "/faq/fraud-alert?rule=8f14e45f-ceea-467a-9c1e-2b2c0f0a1234",
        ],
    )
    def test_same_origin_paths_are_kept(self, url):
        assert safe_click_path(url) == url

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example/faq",
            "//evil.example/faq",
            "http://evil.example",
            "/faq/../../etc/passwd",
            "\\\\evil.example\\share",
            "javascript:alert(1)",
            "faq",
            "",
            None,
        ],
    )
    def test_off_origin_and_malformed_targets_are_refused(self, url):
        assert safe_click_path(url) is None


class _FakeDb:

    def __init__(self):
        self.jobs = []

    async def rpush(self, _key, job):
        self.jobs.append(job)
        return len(self.jobs)


class TestEnqueueDropsUnsafeLinks:
    @pytest.mark.asyncio
    async def test_safe_url_survives(self):
        db = _FakeDb()
        await enqueue_push(
            db,
            notification_type="fraud_alert",
            target_keys=["push_subscription:a:b"],
            title="t",
            body="b",
            url="/faq/fraud-alert",
        )
        assert db.jobs[0]["url"] == "/faq/fraud-alert"

    @pytest.mark.asyncio
    async def test_absolute_url_is_dropped_but_notification_still_sent(self):
        db = _FakeDb()
        sent = await enqueue_push(
            db,
            notification_type="fraud_alert",
            target_keys=["push_subscription:a:b"],
            title="t",
            body="b",
            url="https://evil.example/",
        )
        assert sent == 1
        assert "url" not in db.jobs[0]


class TestNotificationsDoNotCollapse:
    def test_two_events_get_distinct_tags(self):
        from api.infrastructure.notifications.push_worker import _notification_tag

        first = _notification_tag({"type": "fraud_alert"}, "job-one")
        second = _notification_tag({"type": "fraud_alert"}, "job-two")
        assert first != second

    def test_explicit_tag_wins_so_repeats_can_collapse_on_purpose(self):
        from api.infrastructure.notifications.push_worker import _notification_tag

        tag = _notification_tag({"type": "fraud_alert", "tag": "same"}, "job-one")
        assert tag == "same"

    def test_actions_only_offered_when_there_is_somewhere_to_go(self):
        from api.infrastructure.notifications.push_worker import _notification_actions

        assert _notification_actions({}) == []
        actions = _notification_actions({"url": "/faq/fraud-alert"})
        assert [a["action"] for a in actions] == ["view", "dismiss"]
        assert all(a["title"] for a in actions)


class TestRuleHelpFields:
    def test_defaults_keep_old_records_loadable(self):
        rule = PushProtectionRule.model_validate(
            {"name": "n", "trigger_domain": "bank.example"}
        )
        assert rule.help_topic is None
        assert rule.custom_help_message is None

    def test_help_topic_must_look_like_a_slug(self):
        with pytest.raises(ValueError):
            PushProtectionRule(
                name="n", trigger_domain="bank.example", help_topic="../etc"
            )


def _faq_client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    app.include_router(faq.faq_router)
    return TestClient(app)


class TestRendering:
    def test_index_lists_the_shipped_topics(self):
        response = _faq_client().get(faq.FAQ_PAGE_PATH)
        assert response.status_code == 200
        assert f"{faq.FAQ_PAGE_PATH}/fraud-alert" in response.text

    def test_index_puts_the_most_urgent_topic_first(self):
        text = _faq_client().get(faq.FAQ_PAGE_PATH).text
        assert text.index("/fraud-alert") < text.index("/certificate-warning")
        assert text.index("/certificate-warning") < text.index("/system-update")

    def test_topic_renders_body_and_severity(self):
        response = _faq_client().get(f"{faq.FAQ_PAGE_PATH}/fraud-alert")
        assert response.status_code == 200
        assert "faq-banner--critical" in response.text
        assert "portal-info-box--error" not in response.text

    def test_every_view_offers_the_root_ca_download(self):
        client = _faq_client()
        for url in (faq.FAQ_PAGE_PATH, f"{faq.FAQ_PAGE_PATH}/fraud-alert"):
            body = client.get(url).text
            assert 'href="/ca.crt"' in body, f"no CA download rendered on {url}"

    def test_certificate_warning_topic_is_reachable(self):
        response = _faq_client().get(f"{faq.FAQ_PAGE_PATH}/certificate-warning")
        assert response.status_code == 200

    def test_unknown_topic_is_404_not_a_redirect_to_the_index(self):
        response = _faq_client().get(f"{faq.FAQ_PAGE_PATH}/no-such-topic")
        assert response.status_code == 404


class TestRuleOverride:
    _RULE_ID = "8f14e45f-ceea-467a-9c1e-2b2c0f0a1234"

    @staticmethod
    def _patch_db(monkeypatch, record):
        from api.core import database

        class _Db:
            async def get(self, _key):
                return record

        monkeypatch.setattr(database, "db", _Db(), raising=False)

    def test_custom_message_is_shown(self, monkeypatch):
        self._patch_db(
            monkeypatch,
            {
                "name": "mBank VoIP",
                "custom_help_message": "Call us on 555-0100 before doing anything.",
                "enabled": True,
                "trigger_domain": "secret-bank.example",
            },
        )
        response = _faq_client().get(
            f"{faq.FAQ_PAGE_PATH}/fraud-alert", params={"rule": self._RULE_ID}
        )
        assert response.status_code == 200
        assert "555-0100" in response.text
        assert "secret-bank.example" not in response.text

    def test_custom_message_is_escaped_not_rendered_as_markup(self, monkeypatch):
        self._patch_db(
            monkeypatch,
            {
                "name": "x",
                "custom_help_message": "<img src=x onerror=alert(1)>",
                "enabled": True,
            },
        )
        response = _faq_client().get(
            f"{faq.FAQ_PAGE_PATH}/fraud-alert", params={"rule": self._RULE_ID}
        )
        assert response.status_code == 200
        assert "<img src=x" not in response.text
        assert "&lt;img" in response.text

    def test_disabled_rule_contributes_nothing(self, monkeypatch):
        self._patch_db(
            monkeypatch,
            {"name": "x", "custom_help_message": "hidden note", "enabled": False},
        )
        response = _faq_client().get(
            f"{faq.FAQ_PAGE_PATH}/fraud-alert", params={"rule": self._RULE_ID}
        )
        assert response.status_code == 200
        assert "hidden note" not in response.text

    def test_malformed_rule_id_does_not_break_the_page(self):
        response = _faq_client().get(
            f"{faq.FAQ_PAGE_PATH}/fraud-alert", params={"rule": "not-a-uuid"}
        )
        assert response.status_code == 200


class TestConfigurablePath:

    @staticmethod
    def _shipped(key: str) -> str:
        import re
        from pathlib import Path

        conf = Path(__file__).resolve().parents[1] / "config" / "system.conf"
        match = re.search(
            rf'^export {key}="([^"]*)"', conf.read_text(encoding="utf-8"), re.MULTILINE
        )
        assert match, f"{key} is not shipped in config/system.conf"
        return match.group(1)

    @staticmethod
    def _with(monkeypatch, **values):
        from api.core import config as cfg

        snapshot = dict(cfg.SYSTEM_CONFIG)
        snapshot.update(values)
        monkeypatch.setattr(cfg, "SYSTEM_CONFIG", snapshot)
        return cfg

    def test_shipped_value_survives_validation(self, monkeypatch):
        shipped = self._shipped("FAQ_PAGE_PATH")
        cfg = self._with(monkeypatch, FAQ_PAGE_PATH=shipped)
        assert cfg.get_faq_page_path() == shipped

    def test_in_code_default_matches_the_shipped_knob(self):
        from api.core.config import _FAQ_PAGE_PATH_DEFAULT

        assert self._shipped("FAQ_PAGE_PATH") == _FAQ_PAGE_PATH_DEFAULT

    def test_reserved_prefix_falls_back(self, monkeypatch):
        from api.core.config import _FAQ_PAGE_PATH_DEFAULT

        cfg = self._with(monkeypatch, FAQ_PAGE_PATH="/admin/help")
        assert cfg.get_faq_page_path() == _FAQ_PAGE_PATH_DEFAULT

    def test_collision_with_the_opt_in_page_falls_back(self, monkeypatch):
        from api.core.config import _FAQ_PAGE_PATH_DEFAULT

        cfg = self._with(
            monkeypatch, FAQ_PAGE_PATH="/onboarding", WEBPUSH_PAGE_PATH="/onboarding"
        )
        assert cfg.get_faq_page_path() == _FAQ_PAGE_PATH_DEFAULT

    def test_nesting_under_the_opt_in_page_falls_back(self, monkeypatch):
        from api.core.config import _FAQ_PAGE_PATH_DEFAULT

        cfg = self._with(
            monkeypatch,
            FAQ_PAGE_PATH="/onboarding/help",
            WEBPUSH_PAGE_PATH="/onboarding",
        )
        assert cfg.get_faq_page_path() == _FAQ_PAGE_PATH_DEFAULT

    def test_trailing_slash_is_trimmed(self, monkeypatch):
        cfg = self._with(monkeypatch, FAQ_PAGE_PATH="/help/")
        assert cfg.get_faq_page_path() == "/help"


class TestExemptFromAuthentication:
    def test_faq_path_is_exempt(self):
        from api.auth.middleware import AuthenticationMiddleware

        middleware = AuthenticationMiddleware()
        assert middleware._is_exempt_path(faq.FAQ_PAGE_PATH)
        assert middleware._is_exempt_path(f"{faq.FAQ_PAGE_PATH}/fraud-alert")

    def test_exemption_is_not_a_loose_prefix(self):
        from api.auth.middleware import AuthenticationMiddleware

        middleware = AuthenticationMiddleware()
        assert not middleware._is_exempt_path(f"{faq.FAQ_PAGE_PATH}-other/secret")
