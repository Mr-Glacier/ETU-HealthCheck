# -*- coding: utf-8 -*-
"""轻量数据库迁移。

项目使用 SQLite 且没有引入 Alembic，这里只做「新增列/新增表 + 旧数据搬运」这类
一次性迁移。每次启动都会执行，迁移是幂等的：已执行过的步骤会被跳过。
"""

import logging
from datetime import datetime
from typing import List

from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

logger = logging.getLogger("healthcheck.migrate")

# SQLite 读出的时间是字符串，需转回 datetime 才能写回 ORM 对象
_DATETIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
)


def _parse_datetime(value) -> datetime:
    """把数据库读出的时间值转成 datetime。"""
    if isinstance(value, datetime):
        return value
    if value is None:
        return datetime.now()
    text_value = str(value).strip()
    for fmt in _DATETIME_FORMATS:
        try:
            return datetime.strptime(text_value, fmt)
        except ValueError:
            continue
    return datetime.now()


def _table_exists(db: Session, name: str) -> bool:
    return name in inspect(db.bind).get_table_names()


def _column_exists(db: Session, table: str, column: str) -> bool:
    inspector = inspect(db.bind)
    if table not in inspector.get_table_names():
        return False
    return any(c["name"] == column for c in inspector.get_columns(table))


def run_migrations(db: Session) -> None:
    """执行全部迁移步骤。"""
    _migrate_probe_smtp_source_column(db)
    _migrate_smtp_config_to_sources(db)
    _migrate_subscribers_to_recipients(db)


def _migrate_probe_smtp_source_column(db: Session) -> None:
    """为旧库中的 probes 表补上 smtp_source_id 列。"""
    if not _table_exists(db, "probes"):
        return
    if _column_exists(db, "probes", "smtp_source_id"):
        return
    db.execute(text("ALTER TABLE probes ADD COLUMN smtp_source_id INTEGER"))
    db.commit()
    logger.info("已为 probes 表新增 smtp_source_id 列")


def _migrate_smtp_config_to_sources(db: Session) -> None:
    """旧的单行 smtp_config 迁移为名为「默认」的 SMTP 源。"""
    if not _table_exists(db, "smtp_config"):
        return

    from app.models.settings import SmtpSource

    if db.query(SmtpSource).count() > 0:
        return

    rows = db.execute(
        text("SELECT host, port, username, password_enc, use_ssl, from_addr, updated_at FROM smtp_config WHERE id = 1")
    ).fetchall()
    if not rows:
        return

    row = rows[0]
    source = SmtpSource(
        name="默认",
        host=row[0],
        port=row[1] or 465,
        username=row[2],
        password_enc=row[3],
        use_ssl=bool(row[4]),
        from_addr=row[5],
        enabled=True,
        created_at=_parse_datetime(row[6]),
        updated_at=_parse_datetime(row[6]),
    )
    db.add(source)
    db.flush()
    db.execute(
        text("UPDATE probes SET smtp_source_id = :sid WHERE smtp_source_id IS NULL"),
        {"sid": source.id},
    )
    db.commit()
    logger.info("已将旧 SMTP 配置迁移为 SMTP 源「默认」")


def _migrate_subscribers_to_recipients(db: Session) -> None:
    """旧的 alert_subscribers 迁移为收件人库 + 探针勾选关系。"""
    if not _table_exists(db, "alert_subscribers"):
        return

    from app.models.probe import ProbeRecipient
    from app.models.settings import Recipient

    rows = db.execute(
        text("SELECT probe_id, email, enabled, created_at FROM alert_subscribers ORDER BY id")
    ).fetchall()
    if not rows:
        return

    if db.query(Recipient).count() == 0:
        for _, email, _, created_at in rows:
            db.add(
                Recipient(
                    name="",
                    email=email,
                    enabled=True,
                    created_at=_parse_datetime(created_at),
                )
            )
        db.flush()

    existing = {(r.probe_id, r.recipient_id) for r in db.query(ProbeRecipient).all()}
    for probe_id, email, enabled, created_at in rows:
        recipient = (
            db.query(Recipient).filter(Recipient.email == email).first()
        )
        if recipient is None:
            continue
        if not enabled:
            recipient.enabled = False
        key = (probe_id, recipient.id)
        if key in existing:
            continue
        db.add(
            ProbeRecipient(
                probe_id=probe_id,
                recipient_id=recipient.id,
                created_at=_parse_datetime(created_at),
            )
        )
        existing.add(key)

    db.commit()
    logger.info("已将旧报警邮箱订阅迁移为收件人库与探针勾选关系")


def migration_steps() -> List[str]:
    """供测试查看当前迁移步骤清单。"""
    return [
        "probes.smtp_source_id 列",
        "smtp_config -> smtp_sources",
        "alert_subscribers -> recipients + probe_recipients",
    ]
