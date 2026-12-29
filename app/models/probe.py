# -*- coding: utf-8 -*-
"""探针、规则与探测结果模型。"""

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.core.db import Base

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
RULE_MODES = ("all", "any")
STATUSES = ("unknown", "up", "down", "degraded")

TARGET_TYPES = (
    "http_status",
    "json_path",
    "response_time",
    "body_contains",
    "header",
)

OPERATORS = (
    "eq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "contains",
    "not_contains",
    "exists",
    "not_exists",
    "regex",
    "in",
    "len_eq",
    "len_gte",
)

SEVERITIES = ("critical", "warning", "info")


class Probe(Base):
    __tablename__ = "probes"
    __table_args__ = (
        CheckConstraint("method IN ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS')", name="ck_probe_method"),
        CheckConstraint("rule_mode IN ('all','any')", name="ck_probe_rule_mode"),
        CheckConstraint("last_status IN ('unknown','up','down','degraded')", name="ck_probe_status"),
        CheckConstraint("interval_seconds BETWEEN 10 AND 86400", name="ck_probe_interval"),
        CheckConstraint("timeout_seconds BETWEEN 1 AND 120", name="ck_probe_timeout"),
        Index("idx_probes_enabled", "enabled"),
        Index("idx_probes_status", "last_status"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, unique=True)
    url = Column(Text, nullable=False)
    method = Column(String(8), nullable=False, default="GET")
    headers_json = Column(Text, nullable=False, default="{}")
    body_json = Column(Text, nullable=True)
    rule_mode = Column(String(8), nullable=False, default="all")
    interval_seconds = Column(Integer, nullable=False, default=300)
    timeout_seconds = Column(Integer, nullable=False, default=15)
    enabled = Column(Boolean, nullable=False, default=True)
    fail_threshold = Column(Integer, nullable=False, default=3)
    recovery_threshold = Column(Integer, nullable=False, default=1)
    cooldown_minutes = Column(Integer, nullable=False, default=30)
    smtp_source_id = Column(
        Integer, ForeignKey("smtp_sources.id", ondelete="SET NULL"), nullable=True
    )
    last_status = Column(String(16), nullable=False, default="unknown")
    last_error = Column(Text, nullable=True)
    fail_count = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False)
    updated_at = Column(DateTime, nullable=False)

    smtp_source = relationship("SmtpSource")
    rules = relationship(
        "ProbeRule",
        back_populates="probe",
        cascade="all, delete-orphan",
        order_by="ProbeRule.sort_order",
    )
    recipient_links = relationship(
        "ProbeRecipient",
        back_populates="probe",
        cascade="all, delete-orphan",
    )
    results = relationship(
        "ProbeResult",
        back_populates="probe",
        cascade="all, delete-orphan",
    )
    alerts = relationship(
        "Alert",
        back_populates="probe",
        cascade="all, delete-orphan",
    )


class ProbeRecipient(Base):
    """探针与收件人库条目的多对多关联（配置探针时勾选）。"""

    __tablename__ = "probe_recipients"
    __table_args__ = (
        UniqueConstraint("probe_id", "recipient_id", name="uq_probe_recipient"),
        Index("idx_probe_recipients_probe", "probe_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    probe_id = Column(
        Integer, ForeignKey("probes.id", ondelete="CASCADE"), nullable=False
    )
    recipient_id = Column(
        Integer, ForeignKey("recipients.id", ondelete="CASCADE"), nullable=False
    )
    created_at = Column(DateTime, nullable=False)

    probe = relationship("Probe", back_populates="recipient_links")
    recipient = relationship("Recipient")


class ProbeRule(Base):
    __tablename__ = "probe_rules"
    __table_args__ = (
        CheckConstraint(
            "target_type IN ('http_status','json_path','response_time','body_contains','header')",
            name="ck_rule_target",
        ),
        CheckConstraint(
            "operator IN ('eq','ne','gt','gte','lt','lte','contains','not_contains',"
            "'exists','not_exists','regex','in','len_eq','len_gte')",
            name="ck_rule_operator",
        ),
        CheckConstraint("severity IN ('critical','warning','info')", name="ck_rule_severity"),
        Index("idx_rules_probe", "probe_id", "enabled"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    probe_id = Column(
        Integer, ForeignKey("probes.id", ondelete="CASCADE"), nullable=False
    )
    target_type = Column(String(24), nullable=False)
    path = Column(String(512), nullable=True)
    operator = Column(String(24), nullable=False)
    expected_json = Column(Text, nullable=True)
    severity = Column(String(16), nullable=False, default="critical")
    enabled = Column(Boolean, nullable=False, default=True)
    sort_order = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False)

    probe = relationship("Probe", back_populates="rules")


class ProbeResult(Base):
    __tablename__ = "probe_results"
    __table_args__ = (Index("idx_results_probe_time", "probe_id", "id"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    probe_id = Column(
        Integer, ForeignKey("probes.id", ondelete="CASCADE"), nullable=False
    )
    ok = Column(Boolean, nullable=False)
    http_status = Column(Integer, nullable=True)
    latency_ms = Column(Integer, nullable=True)
    failed_rule_id = Column(
        Integer, ForeignKey("probe_rules.id", ondelete="SET NULL"), nullable=True
    )
    message = Column(Text, nullable=True)
    response_snippet = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False)

    probe = relationship("Probe", back_populates="results")
