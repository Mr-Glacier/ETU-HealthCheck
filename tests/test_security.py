# -*- coding: utf-8 -*-
"""安全模块单元测试：SSRF 校验、邮箱、请求头、密码哈希。"""

import pytest

from app.core.security import (
    SecurityError,
    hash_password,
    is_valid_email,
    sanitize_email,
    sanitize_headers,
    verify_password,
)


class TestEmail:
    @pytest.mark.parametrize(
        "email",
        [
            "ops@example.com",
            "a.b+c@sub.domain.co",
            "user_1@mail.cn",
        ],
    )
    def test_valid(self, email):
        assert is_valid_email(email) is True

    @pytest.mark.parametrize(
        "email",
        [
            "",
            "no-at-sign",
            "@example.com",
            "user@",
            "user@localhost",
            "user@@example.com",
            "user..name@example.com",
            "user@example.c",
            "a" * 65 + "@example.com",
            "user@example.com\r\nBcc: attacker@evil.com",
        ],
    )
    def test_invalid(self, email):
        assert is_valid_email(email) is False

    def test_header_injection_blocked(self):
        with pytest.raises(SecurityError):
            sanitize_email("user@example.com\r\nBcc: evil@x.com")

    def test_sanitize_strips(self):
        assert sanitize_email("  ops@example.com  ") == "ops@example.com"


class TestHeaders:
    def test_normal_headers_kept(self):
        result = sanitize_headers({"Accept": "application/json"})
        assert result == {"Accept": "application/json"}

    @pytest.mark.parametrize(
        "header",
        ["Host", "host", "X-Forwarded-For", "x-real-ip", "Content-Length", "Connection"],
    )
    def test_blocked_headers_rejected(self, header):
        with pytest.raises(SecurityError):
            sanitize_headers({header: "x"})

    def test_crlf_injection_rejected(self):
        with pytest.raises(SecurityError):
            sanitize_headers({"X-Custom": "value\r\nInjected: yes"})

    def test_invalid_header_name_rejected(self):
        with pytest.raises(SecurityError):
            sanitize_headers({"Bad Header": "value"})

    def test_empty_ok(self):
        assert sanitize_headers({}) == {}
        assert sanitize_headers(None) == {}


class TestPassword:
    def test_hash_and_verify(self):
        hashed = hash_password("s3cret-pass")
        assert hashed != "s3cret-pass"
        assert verify_password(hashed, "s3cret-pass") is True
        assert verify_password(hashed, "wrong") is False

    def test_hash_is_salted(self):
        assert hash_password("same") != hash_password("same")


class TestSSRF:
    def test_private_ip_blocked(self):
        from app.core.security import validate_probe_url

        with pytest.raises(SecurityError):
            validate_probe_url("http://127.0.0.1/health", [])

    def test_non_http_scheme_blocked(self):
        from app.core.security import validate_probe_url

        for url in ["file:///etc/passwd", "ftp://example.com", "gopher://x"]:
            with pytest.raises(SecurityError):
                validate_probe_url(url, [])

    def test_credentials_in_url_blocked(self):
        from app.core.security import validate_probe_url

        with pytest.raises(SecurityError):
            validate_probe_url("http://user:pass@example.com/", [])

    def test_host_not_in_allowlist(self):
        from app.core.security import validate_probe_url

        with pytest.raises(SecurityError):
            validate_probe_url("https://api.example.com/x", ["allowed.com"])

    def test_allowlist_wildcard(self):
        from app.core.security import validate_probe_url

        # 通配符匹配，但解析会失败（域名不存在），因此只验证白名单逻辑本身
        from app.core.security import _host_is_allowed

        assert _host_is_allowed("api.example.com", ["*.example.com"]) is True
        assert _host_is_allowed("example.com", ["*.example.com"]) is False
        assert _host_is_allowed("api.other.com", ["*.example.com"]) is False

    def test_empty_allowlist_allows_any_host(self):
        from app.core.security import _host_is_allowed

        assert _host_is_allowed("anything.com", []) is True
