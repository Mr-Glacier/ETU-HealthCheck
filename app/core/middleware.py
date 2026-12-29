# -*- coding: utf-8 -*-
"""自定义中间件。Starlette 0.50 未内置 SecurityHeadersMiddleware，故自行实现。"""

from starlette.middleware.base import BaseHTTPMiddleware


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """为所有响应附加安全响应头。"""

    def __init__(self, app, content_security_policy: str = "", **kwargs):
        super().__init__(app)
        self.csp = content_security_policy
        self.referrer_policy = kwargs.get("referrer_policy", "same-origin")
        self.x_content_type_options = kwargs.get("x_content_type_options", "nosniff")
        self.x_frame_options = kwargs.get("x_frame_options", "DENY")

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        headers = response.headers
        if self.csp:
            headers["Content-Security-Policy"] = self.csp
        if self.referrer_policy:
            headers["Referrer-Policy"] = self.referrer_policy
        if self.x_content_type_options:
            headers["X-Content-Type-Options"] = self.x_content_type_options
        if self.x_frame_options:
            headers["X-Frame-Options"] = self.x_frame_options
        headers.setdefault("X-XSS-Protection", "0")
        headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        return response
