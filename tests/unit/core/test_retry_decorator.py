#!/usr/bin/env python3

from api.core.decorators.retry import (
    DEFAULT_BASE_DELAY,
    DEFAULT_MAX_ATTEMPTS,
    is_redis_watch_error,
)


class TestIsRedisWatchError:

    def test_watch_in_message(self):
        assert is_redis_watch_error(Exception("WATCH error occurred"))

    def test_modified_in_message(self):
        assert is_redis_watch_error(Exception("Key was MODIFIED"))

    def test_case_insensitive(self):
        assert is_redis_watch_error(Exception("watch error"))

    def test_not_watch_error(self):
        assert not is_redis_watch_error(Exception("Connection refused"))


class TestRetryConstants:

    def test_default_max_attempts(self):
        assert DEFAULT_MAX_ATTEMPTS == 5

    def test_default_base_delay(self):
        assert DEFAULT_BASE_DELAY == 0.05
