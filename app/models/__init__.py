# -*- coding: utf-8 -*-
"""模型汇总，供 Base.metadata.create_all 注册全部表。"""

from app.models.alert import Alert
from app.models.probe import Probe, ProbeRecipient, ProbeResult, ProbeRule
from app.models.settings import (
    AuditLog,
    Recipient,
    SmtpSource,
    UrlAllowlist,
    User,
)

__all__ = [
    "Alert",
    "Probe",
    "ProbeRecipient",
    "ProbeResult",
    "ProbeRule",
    "AuditLog",
    "Recipient",
    "SmtpSource",
    "UrlAllowlist",
    "User",
]
