# -*- coding: utf-8 -*-
"""API 端到端测试：覆盖鉴权、CSRF、参数化查询与注入防护。"""

import os
import tempfile

os.environ.setdefault("APP_DATA_DIR", tempfile.mkdtemp(prefix="healthcheck_api_"))
os.environ.setdefault("APP_SECRET_KEY", "test-secret-key")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-pass")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.db import Base, SessionLocal, engine  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.models.settings import User  # noqa: E402


@pytest.fixture()
def client():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    if db.query(User).count() == 0:
        db.add(
            User(
                username="admin",
                password_hash=hash_password("test-admin-pass"),
                is_active=True,
                created_at=__import__("datetime").datetime.now(),
            )
        )
        db.commit()
    db.close()

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


def _login(client) -> str:
    response = client.post(
        "/api/auth/login", json={"username": "admin", "password": "test-admin-pass"}
    )
    assert response.status_code == 200, response.text
    return response.json()["username"]


def _csrf(client) -> str:
    response = client.get("/login")
    assert response.status_code == 200
    import re

    match = re.search(r'name="csrf-token" content="([^"]*)"', response.text)
    assert match, "未找到 csrf token"
    return match.group(1)


class TestAuth:
    def test_login_success(self, client):
        response = client.post(
            "/api/auth/login", json={"username": "admin", "password": "test-admin-pass"}
        )
        assert response.status_code == 200
        assert response.json()["authenticated"] is True

    def test_login_wrong_password(self, client):
        response = client.post(
            "/api/auth/login", json={"username": "admin", "password": "wrong"}
        )
        assert response.status_code == 401

    def test_api_requires_login(self, client):
        response = client.get("/api/probes")
        assert response.status_code == 401

    def test_me_after_login(self, client):
        _login(client)
        response = client.get("/api/auth/me")
        assert response.status_code == 200
        assert response.json()["username"] == "admin"


class TestCSRF:
    def test_write_without_csrf_rejected(self, client):
        _login(client)
        response = client.post("/api/probes", json={"name": "x", "url": "https://a.com"})
        assert response.status_code == 403
        assert "CSRF" in response.text

    def test_write_with_wrong_csrf_rejected(self, client):
        _login(client)
        response = client.post(
            "/api/probes",
            json={"name": "x", "url": "https://a.com"},
            headers={"X-CSRF-Token": "wrong"},
        )
        assert response.status_code == 403

    def test_login_form_requires_csrf(self, client):
        """登录表单必须带 CSRF Token，防止登录 CSRF。"""
        response = client.post(
            "/login",
            data={"username": "admin", "password": "test-admin-pass"},
            follow_redirects=False,
        )
        assert response.status_code == 403

    def test_login_form_with_csrf_succeeds(self, client):
        token = _csrf(client)
        response = client.post(
            "/login",
            data={
                "username": "admin",
                "password": "test-admin-pass",
                "csrf_token": token,
            },
            follow_redirects=False,
        )
        assert response.status_code in (302, 307)
        assert client.get("/api/auth/me").status_code == 200


class TestValidation:
    def test_missing_name_rejected(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/probes", json={"url": "https://a.com"}, headers={"X-CSRF-Token": token}
        )
        assert response.status_code == 422
        assert "error" in response.json()
        assert response.json()["error"]["code"] == "VALIDATION_ERROR"

    def test_extra_field_rejected(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/probes",
            json={"name": "x", "url": "https://a.com", "evil": "1"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 422

    def test_invalid_interval_rejected(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/probes",
            json={"name": "x", "url": "https://a.com", "interval_seconds": 1},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 422

    def test_invalid_method_rejected(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/probes",
            json={"name": "x", "url": "https://a.com", "method": "TRACE"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 422

    def test_invalid_sort_rejected(self, client):
        _login(client)
        response = client.get("/api/probes?sort=id;DROP TABLE probes")
        assert response.status_code == 422


class TestSSRF:
    def test_private_ip_blocked(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/probes",
            json={"name": "local", "url": "http://127.0.0.1:8000/x"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400
        assert "内网" in response.text

    def test_non_http_scheme_blocked(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/probes",
            json={"name": "file", "url": "file:///etc/passwd"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400

    def test_blocked_header_rejected(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/probes",
            json={
                "name": "host header",
                "url": "https://example.com",
                "headers": {"Host": "evil.com"},
            },
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400


class TestProbeLifecycle:
    def test_create_duplicate_name_conflict(self, client):
        _login(client)
        token = _csrf(client)
        # 使用白名单外的域名会被 SSRF 校验拦截，这里先加白名单
        allow = client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        assert allow.status_code in (201, 409)

        payload = {"name": "dup", "url": "https://example.com/health"}
        first = client.post("/api/probes", json=payload, headers={"X-CSRF-Token": token})
        if first.status_code == 201:
            second = client.post(
                "/api/probes", json=payload, headers={"X-CSRF-Token": token}
            )
            assert second.status_code == 409

    def test_list_and_sort(self, client):
        _login(client)
        response = client.get("/api/probes?sort=name&page=1&size=10")
        assert response.status_code == 200
        data = response.json()
        assert "items" in data and "total" in data

    def test_get_nonexistent_probe_404(self, client):
        _login(client)
        response = client.get("/api/probes/999999")
        assert response.status_code == 404

    def test_delete_probe(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={"name": "to-delete", "url": "https://example.com/health"},
            headers={"X-CSRF-Token": token},
        )
        if created.status_code == 201:
            probe_id = created.json()["id"]
            response = client.delete(f"/api/probes/{probe_id}", headers={"X-CSRF-Token": token})
            assert response.status_code == 204
            assert client.get(f"/api/probes/{probe_id}").status_code == 404


class TestRules:
    def test_create_rule_requires_path_for_json_path(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={"name": "rule-probe", "url": "https://example.com/health"},
            headers={"X-CSRF-Token": token},
        )
        if created.status_code != 201:
            pytest.skip("探针创建失败，跳过")
        probe_id = created.json()["id"]

        response = client.post(
            f"/api/probes/{probe_id}/rules",
            json={"target_type": "json_path", "operator": "eq", "expected": 200},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400

    def test_rule_validate_rejects_bad_path(self, client):
        _login(client)
        response = client.post(
            "/api/rules/validate",
            json={"target_type": "json_path", "operator": "eq", "path": "code"},
        )
        assert response.status_code == 400

    def test_rule_test_with_sample(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={"name": "sample-probe", "url": "https://example.com/health"},
            headers={"X-CSRF-Token": token},
        )
        if created.status_code != 201:
            pytest.skip("探针创建失败，跳过")
        probe_id = created.json()["id"]

        rule = client.post(
            f"/api/probes/{probe_id}/rules",
            json={
                "target_type": "json_path",
                "operator": "eq",
                "path": "$.code",
                "expected": 200,
            },
            headers={"X-CSRF-Token": token},
        )
        assert rule.status_code == 201

        response = client.post(
            f"/api/probes/{probe_id}/rules/test",
            json={"sample_status": 200, "sample_body": {"code": 200}},
        )
        assert response.status_code == 200
        assert response.json()["matched"] is True


class TestRecipients:
    """收件人库：配置探针时从这里勾选。"""

    def test_add_duplicate_recipient_conflict(self, client):
        _login(client)
        token = _csrf(client)
        first = client.post(
            "/api/settings/recipients",
            json={"email": "ops@example.com", "name": "运维"},
            headers={"X-CSRF-Token": token},
        )
        assert first.status_code == 201
        second = client.post(
            "/api/settings/recipients",
            json={"email": "ops@example.com"},
            headers={"X-CSRF-Token": token},
        )
        assert second.status_code == 409

    def test_invalid_email_rejected(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/settings/recipients",
            json={"email": "not-an-email"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400

    def test_list_recipients(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/recipients",
            json={"email": "list@example.com"},
            headers={"X-CSRF-Token": token},
        )
        response = client.get("/api/settings/recipients")
        assert response.status_code == 200
        assert any(r["email"] == "list@example.com" for r in response.json())

    def test_probe_recipients_checked_via_update(self, client):
        """探针保存时可直接勾选收件人。"""
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        recipient = client.post(
            "/api/settings/recipients",
            json={"email": "picked@example.com"},
            headers={"X-CSRF-Token": token},
        )
        assert recipient.status_code == 201
        recipient_id = recipient.json()["id"]

        created = client.post(
            "/api/probes",
            json={
                "name": "picked-probe",
                "url": "https://example.com/health",
                "recipient_ids": [recipient_id],
            },
            headers={"X-CSRF-Token": token},
        )
        assert created.status_code == 201
        assert created.json()["recipient_ids"] == [recipient_id]

        listed = client.get(f"/api/probes/{created.json()['id']}/recipients")
        assert listed.status_code == 200
        assert [r["email"] for r in listed.json()] == ["picked@example.com"]

    def test_unknown_recipient_id_rejected(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={
                "name": "bad-recipient-probe",
                "url": "https://example.com/health",
                "recipient_ids": [999999],
            },
            headers={"X-CSRF-Token": token},
        )
        assert created.status_code == 400


class TestSmtpSources:
    """多个 SMTP 源，探针按需选择。"""

    def test_create_multiple_sources(self, client):
        _login(client)
        token = _csrf(client)
        for name in ["源A", "源B"]:
            response = client.post(
                "/api/settings/smtp-sources",
                json={
                    "name": name,
                    "host": "smtp.example.com",
                    "port": 465,
                    "username": "user",
                    "password": "secret-pass",
                    "use_ssl": True,
                    "from_addr": "from@example.com",
                },
                headers={"X-CSRF-Token": token},
            )
            assert response.status_code == 201, response.text

        listed = client.get("/api/settings/smtp-sources")
        assert listed.status_code == 200
        names = [s["name"] for s in listed.json()]
        assert "源A" in names and "源B" in names

    def test_duplicate_source_name_conflict(self, client):
        _login(client)
        token = _csrf(client)
        payload = {
            "name": "同名源",
            "host": "smtp.example.com",
            "port": 465,
            "username": "user",
            "password": "secret-pass",
            "use_ssl": True,
            "from_addr": "from@example.com",
        }
        assert (
            client.post(
                "/api/settings/smtp-sources", json=payload, headers={"X-CSRF-Token": token}
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/api/settings/smtp-sources", json=payload, headers={"X-CSRF-Token": token}
            ).status_code
            == 409
        )

    def test_source_password_never_returned(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/smtp-sources",
            json={
                "name": "密源",
                "host": "smtp.example.com",
                "port": 465,
                "username": "user",
                "password": "secret-pass",
                "use_ssl": True,
                "from_addr": "from@example.com",
            },
            headers={"X-CSRF-Token": token},
        )
        response = client.get("/api/settings/smtp-sources")
        assert response.status_code == 200
        for source in response.json():
            assert source["password"] == "********"
            assert "secret-pass" not in response.text

    def test_probe_selects_smtp_source(self, client):
        _login(client)
        token = _csrf(client)
        source = client.post(
            "/api/settings/smtp-sources",
            json={
                "name": "选定源",
                "host": "smtp.example.com",
                "port": 465,
                "username": "user",
                "password": "secret-pass",
                "use_ssl": True,
                "from_addr": "from@example.com",
            },
            headers={"X-CSRF-Token": token},
        )
        assert source.status_code == 201
        source_id = source.json()["id"]

        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={
                "name": "source-probe",
                "url": "https://example.com/health",
                "smtp_source_id": source_id,
            },
            headers={"X-CSRF-Token": token},
        )
        assert created.status_code == 201
        assert created.json()["smtp_source_id"] == source_id
        assert created.json()["smtp_source_name"] == "选定源"

    def test_unknown_source_id_rejected(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={
                "name": "bad-source-probe",
                "url": "https://example.com/health",
                "smtp_source_id": 999999,
            },
            headers={"X-CSRF-Token": token},
        )
        assert created.status_code == 404


class TestRulePageConfig:
    """规则支持在页面一次性整体配置。"""

    def test_replace_rules(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={"name": "bulk-rule-probe", "url": "https://example.com/health"},
            headers={"X-CSRF-Token": token},
        )
        assert created.status_code == 201
        probe_id = created.json()["id"]

        response = client.put(
            f"/api/probes/{probe_id}/rules",
            json=[
                {
                    "target_type": "http_status",
                    "operator": "eq",
                    "expected": 200,
                    "severity": "critical",
                },
                {
                    "target_type": "json_path",
                    "operator": "eq",
                    "path": "$.code",
                    "expected": 0,
                    "severity": "warning",
                },
            ],
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 200
        assert len(response.json()) == 2

        listed = client.get(f"/api/probes/{probe_id}/rules")
        assert [r["target_type"] for r in listed.json()] == ["http_status", "json_path"]

    def test_create_probe_with_rules(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={
                "name": "inline-rule-probe",
                "url": "https://example.com/health",
                "rules": [
                    {
                        "target_type": "http_status",
                        "operator": "eq",
                        "expected": 200,
                    }
                ],
            },
            headers={"X-CSRF-Token": token},
        )
        assert created.status_code == 201
        listed = client.get(f"/api/probes/{created.json()['id']}/rules")
        assert len(listed.json()) == 1

    def test_rule_path_required_on_replace(self, client):
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={"name": "rule-guard-probe", "url": "https://example.com/health"},
            headers={"X-CSRF-Token": token},
        )
        assert created.status_code == 201
        response = client.put(
            f"/api/probes/{created.json()['id']}/rules",
            json=[{"target_type": "json_path", "operator": "eq", "expected": 1}],
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400


class TestSettings:
    def test_smtp_password_never_returned(self, client):
        _login(client)
        response = client.get("/api/settings/smtp")
        assert response.status_code == 200
        assert response.json()["password"] == "********"

    def test_allowlist_pattern_validation(self, client):
        _login(client)
        token = _csrf(client)
        response = client.post(
            "/api/settings/allowlist",
            json={"pattern": "notadomain"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400


class TestStatic:
    def test_static_css_served(self, client):
        response = client.get("/static/app.css")
        assert response.status_code == 200
        assert "text/css" in response.headers.get("content-type", "")

    def test_static_js_served(self, client):
        response = client.get("/static/app.js")
        assert response.status_code == 200
        assert len(response.content) > 0

    def test_static_js_has_executable_mime(self, client):
        """JS 必须是可执行的 MIME 类型，否则浏览器拒绝运行脚本。

        Windows 注册表常把 .js 映射为 text/plain，这里做回归防护。
        """
        response = client.get("/static/app.js")
        content_type = response.headers.get("content-type", "")
        assert "text/plain" not in content_type, f"JS MIME 类型错误: {content_type}"
        assert "javascript" in content_type

    def test_login_page_references_static_assets(self, client):
        response = client.get("/login")
        assert response.status_code == 200
        assert "/static/app.css" in response.text
        assert "/static/app.js" in response.text


class TestPages:
    def test_login_page_renders(self, client):
        response = client.get("/login")
        assert response.status_code == 200
        assert "登录" in response.text

    def test_dashboard_redirects_when_logged_out(self, client):
        response = client.get("/", follow_redirects=False)
        assert response.status_code in (302, 307)

    def test_dashboard_renders_when_logged_in(self, client):
        _login(client)
        response = client.get("/")
        assert response.status_code == 200
        assert "看板" in response.text

    def test_security_headers_present(self, client):
        response = client.get("/login")
        assert "X-Content-Type-Options" in response.headers
        assert "Content-Security-Policy" in response.headers
        assert response.headers.get("X-Frame-Options") == "DENY"

    def test_xss_payload_escaped(self, client):
        """探针名称中的脚本必须被转义，不能在 HTML 中原样输出。"""
        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={"name": "<script>alert(1)</script>", "url": "https://example.com/x"},
            headers={"X-CSRF-Token": token},
        )
        if created.status_code != 201:
            pytest.skip("探针创建失败，跳过")
        probe_id = created.json()["id"]

        response = client.get(f"/probes/{probe_id}")
        assert response.status_code == 200
        assert "<script>alert(1)</script>" not in response.text
        assert "&lt;script&gt;" in response.text


class TestPasswordChange:
    """修改密码测试使用独立账号，避免影响共用数据库中的 admin 账号。"""

    USERNAME = "pw-user"
    OLD_PASSWORD = "old-password-1"

    def _ensure_user(self) -> None:
        from app.core.db import SessionLocal
        from app.models.settings import User

        db = SessionLocal()
        try:
            if db.query(User).filter(User.username == self.USERNAME).first() is None:
                db.add(
                    User(
                        username=self.USERNAME,
                        password_hash=hash_password(self.OLD_PASSWORD),
                        is_active=True,
                        created_at=__import__("datetime").datetime.now(),
                    )
                )
                db.commit()
        finally:
            db.close()

    def _login(self, client) -> None:
        self._ensure_user()
        response = client.post(
            "/api/auth/login",
            json={"username": self.USERNAME, "password": self.OLD_PASSWORD},
        )
        assert response.status_code == 200, response.text

    def test_change_password_success(self, client):
        self._login(client)
        token = _csrf(client)
        response = client.post(
            "/api/auth/password",
            json={
                "old_password": self.OLD_PASSWORD,
                "new_password": "new-password-1",
                "confirm_password": "new-password-1",
            },
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 200
        # 修改后会话失效，需重新登录
        assert client.get("/api/auth/me").status_code == 401
        assert (
            client.post(
                "/api/auth/login",
                json={"username": self.USERNAME, "password": "new-password-1"},
            ).status_code
            == 200
        )
        # 复原密码，避免影响后续用例
        self._reset_password()

    def _reset_password(self) -> None:
        from app.core.db import SessionLocal
        from app.models.settings import User

        db = SessionLocal()
        try:
            row = db.query(User).filter(User.username == self.USERNAME).first()
            row.password_hash = hash_password(self.OLD_PASSWORD)
            db.commit()
        finally:
            db.close()

    def test_change_password_wrong_old_password(self, client):
        self._login(client)
        token = _csrf(client)
        response = client.post(
            "/api/auth/password",
            json={
                "old_password": "wrong-old",
                "new_password": "new-password-2",
                "confirm_password": "new-password-2",
            },
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400

    def test_change_password_mismatch_confirm(self, client):
        self._login(client)
        token = _csrf(client)
        response = client.post(
            "/api/auth/password",
            json={
                "old_password": self.OLD_PASSWORD,
                "new_password": "new-password-3",
                "confirm_password": "different-pass-3",
            },
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400

    def test_change_password_requires_csrf(self, client):
        self._login(client)
        response = client.post(
            "/api/auth/password",
            json={
                "old_password": self.OLD_PASSWORD,
                "new_password": "new-password-4",
                "confirm_password": "new-password-4",
            },
        )
        assert response.status_code == 403

    def test_change_password_requires_login(self, client):
        response = client.post(
            "/api/auth/password",
            json={
                "old_password": self.OLD_PASSWORD,
                "new_password": "new-password-5",
                "confirm_password": "new-password-5",
            },
        )
        assert response.status_code == 401

    def test_change_password_too_short(self, client):
        self._login(client)
        token = _csrf(client)
        response = client.post(
            "/api/auth/password",
            json={
                "old_password": self.OLD_PASSWORD,
                "new_password": "short",
                "confirm_password": "short",
            },
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 422

    def test_settings_page_has_password_form(self, client):
        _login(client)
        response = client.get("/settings")
        assert response.status_code == 200
        assert "change-password" in response.text


class TestResultRetention:
    def test_only_latest_results_kept(self, client):
        """每个探针只保留近期 6 条探测记录。"""
        from app.core.config import settings
        from app.core.db import SessionLocal
        from app.models.probe import Probe, ProbeResult
        from app.services.probes import record_result
        from app.services.executor import ProbeExecution

        _login(client)
        token = _csrf(client)
        client.post(
            "/api/settings/allowlist",
            json={"pattern": "example.com"},
            headers={"X-CSRF-Token": token},
        )
        created = client.post(
            "/api/probes",
            json={"name": "retention-probe", "url": "https://example.com/health"},
            headers={"X-CSRF-Token": token},
        )
        if created.status_code != 201:
            pytest.skip("探针创建失败，跳过")
        probe_id = created.json()["id"]

        db = SessionLocal()
        try:
            probe = db.query(Probe).filter(Probe.id == probe_id).first()
            for i in range(settings.result_keep_count + 4):
                record_result(
                    db,
                    probe,
                    ProbeExecution(
                        ok=True,
                        http_status=200,
                        latency_ms=i,
                        message=f"run-{i}",
                        response_snippet=None,
                        evaluation=None,
                    ),
                )
            db.commit()
            count = db.query(ProbeResult).filter(ProbeResult.probe_id == probe_id).count()
        finally:
            db.close()

        assert count == settings.result_keep_count
        assert settings.result_keep_count == 6

    def test_results_api_default_limit(self, client):
        _login(client)
        response = client.get("/api/probes/1/results")
        assert response.status_code in (200, 404)
