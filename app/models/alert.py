# -*- coding: utf-8 -*-
"""告警记录模型。

报警邮箱改为「收件人库 + 探针勾选」，关联表见 app.models.probe.ProbeRecipient。
"""

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.core.db import Base

ALERT_LEVELS = ("critical", "warning", "info", "recovery")
ALERT_STATUSES = ("pending", "sent", "failed", "suppressed")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(
            "level IN ('critical','warning','info','recovery')", name="ck_alert_level"
        ),
        CheckConstraint(
            "status IN ('pending','sent','failed','suppressed')", name="ck_alert_status"
        ),
        Index("idx_alerts_probe_time", "probe_id", "id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    probe_id = Column(
        Integer, ForeignKey("probes.id", ondelete="CASCADE"), nullable=False
    )
    level = Column(String(16), nullable=False)
    status = Column(String(16), nullable=False, default="pending")
    message = Column(Text, nullable=False)
    recipients = Column(Text, nullable=False)
    mail_error = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False)

    probe = relationship("Probe", back_populates="alerts")
