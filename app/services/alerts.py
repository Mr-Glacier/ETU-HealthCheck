# -*- coding: utf-8 -*-
"""告警判定与邮件发送。

流程：
- 探测失败 -> fail_count 累加
- 达到 fail_threshold 且不在冷却期 -> 发送告警邮件
- 探测成功 -> fail_count 归零，若此前有未恢复告警则发送恢复通知
"""

import logging

from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.probe import Probe
from app.services import probes as probe_service
from app.services.executor import ProbeExecution
from app.services.mailer import MailError, send_mail

logger = logging.getLogger("healthcheck.alerts")


def _worst_severity(specs) -> str:
    order = {"critical": 0, "warning": 1, "info": 2}
    worst = "critical"
    for spec in specs:
        if order.get(spec.severity, 3) < order.get(worst, 3):
            worst = spec.severity
    return worst


def handle_probe_failure(
    db: Session, probe: Probe, execution: ProbeExecution
) -> None:
    """处理一次探测失败，必要时发送告警。"""
    if probe.fail_count < probe.fail_threshold:
        logger.info(
            "探针 %s 失败 %s/%s，未达告警阈值",
            probe.name,
            probe.fail_count,
            probe.fail_threshold,
        )
        return

    specs = probe_service.build_rule_specs(probe)
    level = _worst_severity(specs)
    subject, body = probe_service.build_alert_body(probe, execution, level)
    recipients = probe_service.active_recipients(db, probe.id)

    if not recipients:
        logger.warning("探针 %s 达到告警阈值但未配置报警邮箱，跳过邮件", probe.name)

    if probe_service.in_cooldown(db, probe.id, probe.cooldown_minutes):
        db.add(
            Alert(
                probe_id=probe.id,
                level=level,
                status="suppressed",
                message=body,
                recipients=",".join(recipients),
                mail_error="处于告警冷却期，已抑制发送",
                created_at=probe_service.now(),
            )
        )
        logger.info("探针 %s 处于告警冷却期，跳过发送", probe.name)
        probe.fail_count = 0
        return

    alert = Alert(
        probe_id=probe.id,
        level=level,
        status="pending",
        message=body,
        recipients=",".join(recipients),
        created_at=probe_service.now(),
    )
    db.add(alert)
    db.flush()

    if recipients:
        try:
            send_mail(db, recipients, subject, body, source_id=probe.smtp_source_id)
            alert.status = "sent"
            alert.mail_error = None
            logger.info("告警邮件已发送 -> %s", ", ".join(recipients))
        except MailError as exc:
            alert.status = "failed"
            alert.mail_error = str(exc)[:500]
            logger.error("告警邮件发送失败: %s", exc)
    else:
        alert.status = "suppressed"
        alert.mail_error = "未配置报警邮箱"

    probe.fail_count = 0


def handle_probe_recovery(db: Session, probe: Probe) -> None:
    """处理探测成功：若最近一条记录是失败告警，则发送恢复通知。

    只看最近一条告警即可：发出恢复通知后最新记录变为 recovery，
    后续连续成功不会重复通知。
    """
    last = probe_service.latest_alert(db, probe.id)
    if last is None:
        return
    if last.level == "recovery":
        return

    recipients = probe_service.active_recipients(db, probe.id)
    subject = f"[恢复] {probe.name} 接口已恢复正常"
    body = "\n".join(
        [
            "接口健康检查恢复通知",
            "=" * 56,
            f"探针名称: {probe.name}",
            f"目标地址: {probe.method} {probe.url}",
            f"恢复时间: {probe_service.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "接口已恢复通过。",
        ]
    )
    alert = Alert(
        probe_id=probe.id,
        level="recovery",
        status="pending",
        message=body,
        recipients=",".join(recipients),
        created_at=probe_service.now(),
    )
    db.add(alert)
    db.flush()

    if recipients:
        try:
            send_mail(db, recipients, subject, body, source_id=probe.smtp_source_id)
            alert.status = "sent"
            alert.mail_error = None
        except MailError as exc:
            alert.status = "failed"
            alert.mail_error = str(exc)[:500]
    else:
        alert.status = "suppressed"
        alert.mail_error = "未配置报警邮箱"
