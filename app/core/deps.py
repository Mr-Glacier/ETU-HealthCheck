# -*- coding: utf-8 -*-
"""请求依赖：会话鉴权、CSRF 校验、登录限流。"""

import time

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.db import get_db

# 内存态登录失败计数（单进程 MVP 足够；多进程部署应换 Redis）
_login_failures: dict = {}


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def register_login_failure(username: str, ip: str) -> None:
    key = f"{username}|{ip}"
    count, _ = _login_failures.get(key, (0, 0.0))
    _login_failures[key] = (count + 1, time.time())


def clear_login_failures(username: str, ip: str) -> None:
    _login_failures.pop(f"{username}|{ip}", None)


def is_login_locked(username: str, ip: str, max_attempts: int, lock_seconds: int) -> bool:
    key = f"{username}|{ip}"
    count, last = _login_failures.get(key, (0, 0.0))
    if count < max_attempts:
        return False
    if time.time() - last > lock_seconds:
        _login_failures.pop(key, None)
        return False
    return True


def current_user(request: Request) -> dict:
    """读取会话中的登录用户。未登录返回空 dict。"""
    return request.session.get("user") or {}


def require_user(request: Request) -> dict:
    user = current_user(request)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="未登录或会话已过期"
        )
    return user


def require_csrf(request: Request) -> None:
    """校验写操作携带的 CSRF Token。"""
    expected = request.session.get("csrf_token")
    provided = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token")
    if not expected or not provided or provided != expected:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="CSRF 校验失败"
        )


def db_session(db: Session = Depends(get_db)) -> Session:
    return db
