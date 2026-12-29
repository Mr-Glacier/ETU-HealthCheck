# -*- coding: utf-8 -*-
"""迁移测试：旧库（smtp_config / alert_subscribers）升级到新结构。"""

import os
import tempfile
from pathlib import Path

os.environ.setdefault("APP_DATA_DIR", tempfile.mkdtemp(prefix="healthcheck_mig_"))
os.environ.setdefault("APP_SECRET_KEY", "test-secret-key")
os.environ.setdefault("FERNET_KEY", "5OGdr-w5xqCEdLDLmyWOZKIhep5iSxCD6rlY0-ZlXIQ=")

import pytest  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import app.models  # noqa: E402,F401  确保所有模型注册到 metadata
from app.core.db import Base  # noqa: E402
from app.core.migrations import run_migrations  # noqa: E402
from app.core.security import encrypt_secret  # noqa: E402


@pytest.fixture()
def legacy_db():
    """构造一张旧结构的库：smtp_config 单行 + alert_subscribers。"""
    engine = create_engine(
        "sqlite:///"
        + (Path(tempfile.mkdtemp(prefix="mig_")) / "legacy.db").as_posix(),
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, future=True)()
    try:
        session.execute(
            text(
                "CREATE TABLE smtp_config ("
                "id INTEGER PRIMARY KEY, host VARCHAR(255) NOT NULL, port INTEGER NOT NULL, "
                "username VARCHAR(255) NOT NULL, password_enc TEXT NOT NULL, "
                "use_ssl BOOLEAN NOT NULL, from_addr VARCHAR(255) NOT NULL, "
                "updated_at DATETIME NOT NULL)"
            )
        )
        session.execute(
            text(
                "CREATE TABLE alert_subscribers ("
                "id INTEGER PRIMARY KEY, probe_id INTEGER NOT NULL, email VARCHAR(255) NOT NULL, "
                "enabled BOOLEAN NOT NULL, created_at DATETIME NOT NULL)"
            )
        )
        session.execute(
            text(
                "INSERT INTO smtp_config "
                "(id, host, port, username, password_enc, use_ssl, from_addr, updated_at) "
                "VALUES (1, 'smtp.old.com', 465, 'old-user', :pw, 1, 'old@example.com', "
                "'2026-01-01 00:00:00')"
            ),
            {"pw": encrypt_secret("old-pass")},
        )
        session.execute(
            text(
                "INSERT INTO alert_subscribers (probe_id, email, enabled, created_at) "
                "VALUES (1, 'legacy@example.com', 1, '2026-01-01 00:00:00')"
            )
        )
        session.commit()
        yield session
    finally:
        session.rollback()
        session.close()
        engine.dispose()


def test_migration_moves_smtp_config_and_subscribers(legacy_db):
    run_migrations(legacy_db)

    from app.models.probe import ProbeRecipient
    from app.models.settings import Recipient, SmtpSource

    sources = legacy_db.query(SmtpSource).all()
    assert len(sources) == 1
    assert sources[0].name == "默认"
    assert sources[0].host == "smtp.old.com"
    assert sources[0].username == "old-user"

    recipients = legacy_db.query(Recipient).all()
    assert [r.email for r in recipients] == ["legacy@example.com"]

    links = legacy_db.query(ProbeRecipient).all()
    assert len(links) == 1
    assert links[0].probe_id == 1
    assert links[0].recipient_id == recipients[0].id


def test_migration_is_idempotent(legacy_db):
    run_migrations(legacy_db)
    run_migrations(legacy_db)

    from app.models.probe import ProbeRecipient
    from app.models.settings import Recipient, SmtpSource

    assert legacy_db.query(SmtpSource).count() == 1
    assert legacy_db.query(Recipient).count() == 1
    assert legacy_db.query(ProbeRecipient).count() == 1


def test_migration_adds_smtp_source_column(legacy_db):
    """旧库没有 smtp_source_id 列时补齐。"""
    # SQLite 不允许直接删除带外键的列，这里直接重建一张旧结构的 probes 表
    legacy_db.execute(text("PRAGMA foreign_keys=OFF"))
    legacy_db.execute(text("ALTER TABLE probes RENAME TO probes_new"))
    legacy_db.execute(
        text(
            "CREATE TABLE probes ("
            "id INTEGER PRIMARY KEY, name VARCHAR(128) NOT NULL UNIQUE, url TEXT NOT NULL, "
            "method VARCHAR(8) NOT NULL, headers_json TEXT NOT NULL, body_json TEXT, "
            "rule_mode VARCHAR(8) NOT NULL, interval_seconds INTEGER NOT NULL, "
            "timeout_seconds INTEGER NOT NULL, enabled BOOLEAN NOT NULL, "
            "fail_threshold INTEGER NOT NULL, recovery_threshold INTEGER NOT NULL, "
            "cooldown_minutes INTEGER NOT NULL, last_status VARCHAR(16) NOT NULL, "
            "last_error TEXT, fail_count INTEGER NOT NULL, "
            "created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"
        )
    )
    legacy_db.execute(text("DROP TABLE probes_new"))
    legacy_db.execute(text("PRAGMA foreign_keys=ON"))
    legacy_db.commit()

    run_migrations(legacy_db)

    columns = [
        row[1]
        for row in legacy_db.execute(text("PRAGMA table_info(probes)")).fetchall()
    ]
    assert "smtp_source_id" in columns
