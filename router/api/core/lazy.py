#!/usr/bin/env python3

from functools import lru_cache


@lru_cache(maxsize=1)
def get_security_manager():
    from ..security.manager import security_manager

    return security_manager
