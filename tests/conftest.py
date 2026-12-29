# -*- coding: utf-8 -*-
"""pytest 全局配置：让测试使用独立的临时数据库。"""

import os
import tempfile

os.environ.setdefault("APP_DATA_DIR", tempfile.mkdtemp(prefix="healthcheck_test_"))
os.environ.setdefault("APP_SECRET_KEY", "test-secret-key")
os.environ.setdefault("FERNET_KEY", "5OGdr-w5xqCEdLDLmyWOZKIhep5iSxCD6rlY0-ZlXIQ=")

import pytest  # noqa: E402


@pytest.fixture()
def db_session():
    from app.core.db import Base, SessionLocal, engine

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.rollback()
        db.close()
