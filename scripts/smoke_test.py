# -*- coding: utf-8 -*-
"""本地冒烟验证脚本：启动真实服务并走一遍关键流程。

用法：python scripts/smoke_test.py
不依赖外部服务，探测目标使用本地回环之外的假地址（预期会失败，用于验证失败路径）。
"""

import os
import re
import sys
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

os.environ.setdefault("APP_DATA_DIR", tempfile.mkdtemp(prefix="hc_smoke_"))
os.environ.setdefault("APP_SECRET_KEY", "smoke-secret-key")
os.environ.setdefault("ADMIN_PASSWORD", "smoke-admin-pass")
os.environ.setdefault("FERNET_KEY", "5OGdr-w5xqCEdLDLmyWOZKIhep5iSxCD6rlY0-ZlXIQ=")

from fastapi.testclient import TestClient  # noqa: E402

from app.core.db import Base, SessionLocal, engine  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.main import app  # noqa: E402
from app.models.settings import User  # noqa: E402

PASSED = []
FAILED = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        PASSED.append(name)
        print(f"  [PASS] {name}")
    else:
        FAILED.append(f"{name} {detail}")
        print(f"  [FAIL] {name} {detail}")


def main() -> int:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    if db.query(User).count() == 0:
        db.add(
            User(
                username="admin",
                password_hash=hash_password("smoke-admin-pass"),
                is_active=True,
                created_at=__import__("datetime").datetime.now(),
            )
        )
        db.commit()
    db.close()

    with TestClient(app) as client:
        print("\n== 1. 认证 ==")
        r = client.post(
            "/api/auth/login", json={"username": "admin", "password": "wrong"}
        )
        check("错误密码返回 401", r.status_code == 401, f"got {r.status_code}")

        # 未登录访问必须用独立会话，否则会继承已登录状态
        with TestClient(app) as anon:
            r = anon.get("/api/probes")
            check("API 未登录返回 401", r.status_code == 401, f"got {r.status_code}")
            r = anon.get("/", follow_redirects=False)
            check("看板未登录跳转登录页", r.status_code in (302, 307), f"got {r.status_code}")

        r = client.post(
            "/api/auth/login", json={"username": "admin", "password": "smoke-admin-pass"}
        )
        check("正确密码登录成功", r.status_code == 200, f"got {r.status_code}")

        page = client.get("/login").text
        m = re.search(r'name="csrf-token" content="([^"]*)"', page)
        check("登录页含 CSRF token", m is not None)
        csrf = m.group(1) if m else ""
        headers = {"X-CSRF-Token": csrf}

        print("\n== 2. CSRF 防护 ==")
        r = client.post("/api/probes", json={"name": "x", "url": "https://a.com"})
        check("缺少 CSRF 被拒绝", r.status_code == 403, f"got {r.status_code}")

        print("\n== 3. CSRF 防护 ==")
        r = client.post("/api/probes", json={"name": "x", "url": "https://a.com"})
        check("缺少 CSRF 被拒绝", r.status_code == 403, f"got {r.status_code}")

        print("\n== 4. SSRF 防护 ==")
        for url, label in [
            ("http://127.0.0.1:9/x", "回环地址"),
            ("http://169.254.169.254/latest/meta-data/", "云元数据地址"),
            ("file:///etc/passwd", "file 协议"),
            ("http://192.168.1.1/", "内网地址"),
        ]:
            r = client.post(
                "/api/probes", json={"name": "t", "url": url}, headers=headers
            )
            check(f"拦截{label}", r.status_code == 400, f"got {r.status_code}")

        print("\n== 5. 白名单与探针创建 ==")
        # 使用可实际解析的公网域名，否则 SSRF 的 DNS 校验会先行失败
        r = client.post(
            "/api/settings/allowlist", json={"pattern": "example.com"}, headers=headers
        )
        check("添加白名单", r.status_code in (201, 409), f"got {r.status_code}")

        r = client.post(
            "/api/probes",
            json={"name": "示例探针", "url": "https://example.com/health"},
            headers=headers,
        )
        check("创建探针", r.status_code == 201, f"got {r.status_code} {r.text[:200]}")
        if r.status_code != 201:
            print("\n探针创建失败，后续用例无法执行，终止。")
            return 1
        probe_id = r.json()["id"]

        r = client.post(
            "/api/probes",
            json={"name": "示例探针", "url": "https://api.example.com/health"},
            headers=headers,
        )
        check("重名返回 409", r.status_code == 409, f"got {r.status_code}")

        print("\n== 6. 规则与命中 ==")
        r = client.post(
            f"/api/probes/{probe_id}/rules",
            json={
                "target_type": "json_path",
                "operator": "eq",
                "path": "$.code",
                "expected": 200,
            },
            headers=headers,
        )
        check("新增 json_path 规则", r.status_code == 201, f"got {r.status_code}")
        rule_id = r.json()["id"] if r.status_code == 201 else None

        r = client.post(
            f"/api/probes/{probe_id}/rules",
            json={"target_type": "json_path", "operator": "eq", "expected": 1},
            headers=headers,
        )
        check("json_path 规则缺 path 被拒绝", r.status_code == 400, f"got {r.status_code}")

        r = client.post(
            f"/api/probes/{probe_id}/rules/test",
            json={"sample_status": 200, "sample_body": {"code": 200}},
        )
        check("样例响应命中规则", r.json().get("matched") is True, r.text[:200])

        r = client.post(
            f"/api/probes/{probe_id}/rules/test",
            json={"sample_status": 200, "sample_body": {"code": 500}},
        )
        check("样例响应未命中规则", r.json().get("matched") is False, r.text[:200])

        print("\n== 7. 收件人库与 SMTP 源 ==")
        r = client.post(
            "/api/settings/recipients",
            json={"email": "ops@example.com", "name": "运维"},
            headers=headers,
        )
        check("添加收件人", r.status_code == 201, f"got {r.status_code}")
        recipient_id = r.json()["id"] if r.status_code == 201 else None

        r = client.post(
            "/api/settings/recipients",
            json={"email": "ops@example.com"},
            headers=headers,
        )
        check("重复收件人返回 409", r.status_code == 409, f"got {r.status_code}")

        r = client.post(
            "/api/settings/recipients",
            json={"email": "bad-email"},
            headers=headers,
        )
        check("非法邮箱被拒绝", r.status_code == 400, f"got {r.status_code}")

        r = client.post(
            "/api/settings/smtp-sources",
            json={
                "name": "冒烟源",
                "host": "smtp.example.com",
                "port": 465,
                "username": "user",
                "password": "smtp-pass",
                "use_ssl": True,
                "from_addr": "from@example.com",
            },
            headers=headers,
        )
        check("新增 SMTP 源", r.status_code == 201, f"got {r.status_code}")
        source_id = r.json()["id"] if r.status_code == 201 else None

        r = client.get("/api/settings/smtp-sources")
        check("SMTP 源列表可读", r.status_code == 200, f"got {r.status_code}")
        check(
            "SMTP 密码不以明文返回",
            all(s["password"] == "********" for s in r.json()),
            r.text[:120],
        )

        print("\n== 8. SQL 注入尝试 ==")
        for payload, label in [
            ("' OR '1'='1", "经典注入串"),
            ("'; DROP TABLE probes; --", "堆叠注入"),
            ("%' UNION SELECT * FROM users --", "UNION 注入"),
        ]:
            r = client.post(
                "/api/settings/recipients",
                json={"email": payload},
                headers=headers,
            )
            check(f"拒绝{label}", r.status_code == 400, f"got {r.status_code}")

        r = client.get("/api/probes?sort=name%3B+DROP+TABLE+probes")
        check("非法排序参数被拒绝", r.status_code == 422, f"got {r.status_code}")

        r = client.get("/api/probes?keyword=%27+OR+%271%27%3D%271")
        check("含注入串的关键字查询仍为 200", r.status_code == 200, f"got {r.status_code}")

        print("\n== 8.5 探针整体配置（源 + 收件人 + 规则） ==")
        r = client.patch(
            f"/api/probes/{probe_id}",
            json={
                "smtp_source_id": source_id,
                "recipient_ids": [recipient_id] if recipient_id else [],
                "rules": [
                    {"target_type": "http_status", "operator": "eq", "expected": 200},
                    {
                        "target_type": "json_path",
                        "operator": "eq",
                        "path": "$.code",
                        "expected": 0,
                    },
                ],
            },
            headers=headers,
        )
        check("整体保存探针配置", r.status_code == 200, f"got {r.status_code} {r.text[:200]}")
        if r.status_code == 200:
            check("SMTP 源已绑定", r.json()["smtp_source_id"] == source_id)
            check(
                "收件人已勾选",
                (not recipient_id) or r.json()["recipient_ids"] == [recipient_id],
                r.text[:200],
            )

        r = client.get(f"/api/probes/{probe_id}/rules")
        check("规则已保存", len(r.json()) == 2, r.text[:200])

        r = client.get(f"/api/probes/{probe_id}/recipients")
        check(
            "探针收件人列表正确",
            (not recipient_id) or [x["email"] for x in r.json()] == ["ops@example.com"],
            r.text[:200],
        )

        print("\n== 9. 数据完整性 ==")
        r = client.get("/api/probes")
        check("探针表仍可查询（未被注入删除）", r.status_code == 200)
        check("探针数量正确", r.json()["total"] >= 1, r.text[:120])
        r = client.get("/api/settings/smtp")
        check("SMTP 密码不以明文返回", r.json()["password"] == "********", r.text[:120])

        print("\n== 10. 页面渲染 ==")
        for path, label in [
            ("/", "看板"),
            ("/probes", "探针列表"),
            ("/probes/new", "新建页"),
            (f"/probes/{probe_id}", "详情页"),
            (f"/probes/{probe_id}/edit", "编辑页"),
            ("/alerts", "告警页"),
            ("/settings", "设置页"),
        ]:
            r = client.get(path)
            check(f"{label}渲染正常", r.status_code == 200, f"got {r.status_code}")

        r = client.get("/")
        check("看板含安全响应头", "Content-Security-Policy" in r.headers)

        print("\n== 11. 清理 ==")
        r = client.delete(f"/api/probes/{probe_id}", headers=headers)
        check("删除探针", r.status_code == 204, f"got {r.status_code}")
        r = client.get(f"/api/probes/{probe_id}")
        check("删除后返回 404", r.status_code == 404, f"got {r.status_code}")

    print("\n" + "=" * 50)
    print(f"通过 {len(PASSED)} 项，失败 {len(FAILED)} 项")
    if FAILED:
        for item in FAILED:
            print(f"  FAILED: {item}")
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
