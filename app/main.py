# -*- coding: utf-8 -*-
"""FastAPI 应用装配。"""

import logging
import mimetypes
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.core.config import settings
from app.core.db import SessionLocal, init_db
from app.core.errors import register_error_handlers
from app.core.middleware import SecurityHeadersMiddleware
from app.core.security import hash_password
from app.models.settings import User
from app.routers import api, pages

STATIC_DIR = Path(__file__).resolve().parent / "static"

# Windows 注册表常把 .js 映射为 text/plain，浏览器会因此拒绝执行脚本，
# 这里显式纠正为标准 MIME 类型。
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/css", ".css")

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("healthcheck")


def ensure_admin() -> None:
    """首次启动时用环境变量中的账号密码创建管理员。"""
    db = SessionLocal()
    try:
        if db.query(User).count() > 0:
            return
        if not settings.admin_password:
            logger.warning(
                "未设置 ADMIN_PASSWORD，且用户表为空。请配置 .env 中的 ADMIN_PASSWORD 后重启。"
            )
            return
        db.add(
            User(
                username=settings.admin_username,
                password_hash=hash_password(settings.admin_password),
                is_active=True,
                created_at=datetime.now(),
            )
        )
        db.commit()
        logger.info("已创建初始管理员账号: %s", settings.admin_username)
    finally:
        db.close()


def _run_migrations() -> None:
    """执行一次性数据库迁移（旧表数据搬运）。"""
    from app.core.migrations import run_migrations

    db = SessionLocal()
    try:
        run_migrations(db)
    except Exception:
        db.rollback()
        logger.exception("数据库迁移失败")
    finally:
        db.close()


def _prune_results() -> None:
    """启动时裁剪历史探测记录，每个探针只保留近期有限条。"""
    from app.services.probes import prune_all_results

    db = SessionLocal()
    try:
        removed = prune_all_results(db, settings.result_keep_count)
        if removed:
            db.commit()
            logger.info("已清理 %s 条历史探测记录", removed)
    except Exception:
        db.rollback()
        logger.exception("清理历史探测记录失败")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    _run_migrations()
    ensure_admin()
    _prune_results()
    try:
        from app.services.scheduler import init_scheduler

        init_scheduler()
    except Exception:
        logger.exception("调度器启动失败，自动探测未启用")
    yield
    try:
        from app.services.scheduler import shutdown_scheduler

        shutdown_scheduler()
    except Exception:
        pass


app = FastAPI(
    title="接口健康检查",
    description="多探针接口监控与邮件告警系统",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

if not settings.debug:
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=settings.allowed_hosts or ["*"],
    )

app.add_middleware(GZipMiddleware, minimum_size=1024)

# 静态资源（CSS/JS）。目录路径基于文件位置，不依赖进程工作目录。
if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
else:
    logger.warning("静态资源目录不存在: %s", STATIC_DIR)

secret = settings.secret_key
if not settings.debug and secret == "dev-insecure-secret":
    secret = secrets.token_urlsafe(32)
    logger.warning("APP_SECRET_KEY 未配置，已使用临时密钥（重启后登录态失效）")

app.add_middleware(
    SessionMiddleware,
    secret_key=secret,
    session_cookie=settings.session_cookie,
    max_age=settings.session_max_age,
    same_site="lax",
    https_only=False,
)


app.add_middleware(
    SecurityHeadersMiddleware,
    content_security_policy=(
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    referrer_policy="same-origin",
    x_content_type_options="nosniff",
    x_frame_options="DENY",
)

register_error_handlers(app)
app.include_router(api.router)
app.include_router(pages.router)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
