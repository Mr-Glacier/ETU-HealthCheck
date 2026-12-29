# -*- coding: utf-8 -*-
"""SMTP 邮件发送。

凭据来源优先级：数据库 smtp_sources（密码为 Fernet 密文） > 环境变量。
支持多个发信源：调用方通过 source_id 指定，未指定时使用第一个启用的源。
密码永不出现在返回值与日志中。
"""

import smtplib
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate
from typing import List, Optional, Tuple

from app.core.config import settings
from app.core.security import SecurityError, decrypt_secret


class MailError(Exception):
    """邮件发送失败。"""


def _resolve_smtp(db, source_id: Optional[int] = None) -> Tuple[str, int, str, str, bool, str]:
    """返回 (host, port, username, password, use_ssl, from_addr)。"""
    from app.models.settings import SmtpSource

    if source_id is not None:
        row = (
            db.query(SmtpSource)
            .filter(SmtpSource.id == source_id, SmtpSource.enabled.is_(True))
            .first()
        )
        if row is None:
            raise MailError("所选 SMTP 源不存在或已停用")
    else:
        row = (
            db.query(SmtpSource)
            .filter(SmtpSource.enabled.is_(True))
            .order_by(SmtpSource.id.asc())
            .first()
        )
        if row is None:
            row = db.query(SmtpSource).order_by(SmtpSource.id.asc()).first()

    if row is not None:
        return (
            row.host,
            row.port,
            row.username,
            decrypt_secret(row.password_enc),
            bool(row.use_ssl),
            row.from_addr,
        )

    if settings.smtp_host and settings.smtp_user and settings.smtp_pass:
        return (
            settings.smtp_host,
            settings.smtp_port,
            settings.smtp_user,
            settings.smtp_pass,
            settings.smtp_port == 465,
            settings.smtp_from or settings.smtp_user,
        )

    raise MailError("尚未配置 SMTP，无法发送邮件")


def send_mail(
    db,
    recipients: List[str],
    subject: str,
    body: str,
    source_id: Optional[int] = None,
) -> None:
    """发送纯文本邮件。失败抛 MailError。"""
    recipients = [r for r in (recipients or []) if r]
    if not recipients:
        raise MailError("没有可用的收件人")

    host, port, username, password, use_ssl, from_addr = _resolve_smtp(db, source_id)

    message = MIMEText(body, "plain", "utf-8")
    message["Subject"] = Header(subject, "utf-8")
    message["From"] = formataddr((str(Header("接口健康检查", "utf-8")), from_addr))
    message["To"] = ", ".join(recipients)
    message["Date"] = formatdate(localtime=True)

    try:
        if use_ssl:
            server = smtplib.SMTP_SSL(host, port, timeout=20)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
            server.ehlo()
            server.starttls()
            server.ehlo()
        try:
            server.login(username, password)
            server.sendmail(from_addr, recipients, message.as_string())
        finally:
            try:
                server.quit()
            except Exception:
                pass
    except smtplib.SMTPException as exc:
        raise MailError(f"SMTP 错误: {exc}") from exc
    except OSError as exc:
        raise MailError(f"网络错误: {exc}") from exc
    except SecurityError:
        raise
    except Exception as exc:
        raise MailError(f"邮件发送失败: {type(exc).__name__}") from exc
