# -*- coding: utf-8 -*-
"""应用配置：全部敏感项只从环境变量读取，不落库、不进日志。"""

import os
from dataclasses import dataclass, field
from typing import List
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"


def _load_dotenv() -> None:
    """极简 .env 读取，避免额外依赖 python-dotenv。"""
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        os.environ.setdefault(key, value)


def _env_bool(key: str, default: bool = False) -> bool:
    raw = os.getenv(key)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    base_dir: Path = BASE_DIR
    data_dir: Path = DATA_DIR
    log_dir: Path = LOG_DIR
    database_url: str = ""

    secret_key: str = "dev-insecure-secret"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = 8000

    admin_username: str = "admin"
    admin_password: str = ""

    fernet_key: str = ""

    smtp_host: str = ""
    smtp_port: int = 465
    smtp_user: str = ""
    smtp_pass: str = ""
    smtp_from: str = ""

    session_cookie: str = "hc_session"
    session_max_age: int = 8 * 3600
    csrf_cookie: str = "hc_csrf"
    csrf_header: str = "X-CSRF-Token"

    login_max_attempts: int = 5
    login_lock_seconds: int = 300

    result_retention_days: int = 30
    audit_retention_days: int = 90
    # 每个探针保留的近期探测记录条数，超出的旧记录会被删除
    result_keep_count: int = 6

    allowed_hosts: List[str] = field(default_factory=list)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "healthcheck.db"


def load_settings() -> Settings:
    _load_dotenv()
    data_dir = Path(os.getenv("APP_DATA_DIR", str(DATA_DIR)))
    data_dir.mkdir(parents=True, exist_ok=True)
    Path(os.getenv("APP_LOG_DIR", str(LOG_DIR))).mkdir(parents=True, exist_ok=True)

    db_url = os.getenv("DATABASE_URL")
    if not db_url:
        db_url = f"sqlite:///{(data_dir / 'healthcheck.db').as_posix()}"

    hosts = os.getenv("ALLOWED_HOSTS", "")
    return Settings(
        data_dir=data_dir,
        database_url=db_url,
        secret_key=os.getenv("APP_SECRET_KEY", "dev-insecure-secret"),
        debug=_env_bool("APP_DEBUG", False),
        host=os.getenv("APP_HOST", "127.0.0.1"),
        port=int(os.getenv("APP_PORT", "8000")),
        admin_username=os.getenv("ADMIN_USERNAME", "admin"),
        admin_password=os.getenv("ADMIN_PASSWORD", ""),
        fernet_key=os.getenv("FERNET_KEY", ""),
        result_keep_count=int(os.getenv("RESULT_KEEP_COUNT", "6")),
        smtp_host=os.getenv("SMTP_HOST", ""),
        smtp_port=int(os.getenv("SMTP_PORT", "465")),
        smtp_user=os.getenv("SMTP_USER", ""),
        smtp_pass=os.getenv("SMTP_PASS", ""),
        smtp_from=os.getenv("SMTP_FROM", ""),
        allowed_hosts=[h.strip() for h in hosts.split(",") if h.strip()],
    )


settings = load_settings()
