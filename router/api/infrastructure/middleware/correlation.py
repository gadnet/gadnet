#!/usr/bin/env python3

import re
import secrets
import uuid
from contextvars import ContextVar

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from ..http.client_ip import get_client_ip

_VALID_CORRELATION_ID = re.compile(r"^[A-Fa-f0-9-]{8,64}$")

correlation_id_var: ContextVar[str] = ContextVar("correlation_id", default="UNKNOWN")

request_id_var: ContextVar[str] = ContextVar("request_id", default="UNKNOWN")

client_ip_var: ContextVar[str | None] = ContextVar("client_ip", default=None)
user_agent_var: ContextVar[str | None] = ContextVar("user_agent", default=None)


class CorrelationIdMiddleware(BaseHTTPMiddleware):

    HEADER_NAME = "X-Correlation-ID"
    REQUEST_HEADER_NAME = "X-Request-ID"

    async def dispatch(self, request: Request, call_next) -> Response:
        inbound = request.headers.get(self.HEADER_NAME)
        if inbound and _VALID_CORRELATION_ID.match(inbound):
            correlation_id = inbound
        else:
            correlation_id = secrets.token_hex(4).upper()

        request_id = str(uuid.uuid4())

        client_ip = get_client_ip(request)
        user_agent = request.headers.get("user-agent")

        request.state.correlation_id = correlation_id
        request.state.request_id = request_id
        request.state.client_ip = client_ip
        request.state.user_agent = user_agent
        token = correlation_id_var.set(correlation_id)
        rid_token = request_id_var.set(request_id)
        ip_token = client_ip_var.set(client_ip)
        ua_token = user_agent_var.set(user_agent)

        try:
            response = await call_next(request)
            response.headers[self.HEADER_NAME] = correlation_id
            response.headers[self.REQUEST_HEADER_NAME] = request_id
            return response
        finally:
            correlation_id_var.reset(token)
            request_id_var.reset(rid_token)
            client_ip_var.reset(ip_token)
            user_agent_var.reset(ua_token)


def get_correlation_id(request: Request) -> str:
    return getattr(request.state, "correlation_id", "UNKNOWN")
