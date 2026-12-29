# -*- coding: utf-8 -*-
"""探针领域的共享服务：配置加载、序列化、探测执行与告警判定。"""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import sanitize_email, sanitize_headers, validate_probe_url
from app.models.alert import Alert
from app.models.probe import Probe, ProbeRecipient, ProbeResult, ProbeRule
from app.models.settings import UrlAllowlist
from app.services.executor import ProbeExecution, execute_probe
from app.services.rule_engine import RuleSpec


def now() -> datetime:
    return datetime.now()


def get_allowlist(db: Session) -> List[str]:
    rows = db.query(UrlAllowlist).filter(UrlAllowlist.enabled.is_(True)).all()
    return [r.pattern for r in rows]


def validate_url(db: Session, url: str) -> str:
    """按当前白名单校验并规范化 URL。"""
    return validate_probe_url(url, get_allowlist(db))


def build_rule_specs(probe: Probe) -> List[RuleSpec]:
    """把数据库规则转成可求值的 RuleSpec 列表。"""
    specs = []
    for rule in probe.rules:
        if not rule.enabled:
            continue
        expected = None
        if rule.expected_json is not None:
            try:
                expected = json.loads(rule.expected_json)
            except (ValueError, TypeError):
                expected = rule.expected_json
        specs.append(
            RuleSpec(
                id=rule.id,
                target_type=rule.target_type,
                operator=rule.operator,
                path=rule.path,
                expected=expected,
                severity=rule.severity,
            )
        )
    return specs


def probe_headers(probe: Probe) -> dict:
    try:
        raw = json.loads(probe.headers_json or "{}")
    except (ValueError, TypeError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return sanitize_headers(raw)


def probe_body(probe: Probe):
    if not probe.body_json:
        return None
    try:
        return json.loads(probe.body_json)
    except (ValueError, TypeError):
        return probe.body_json


def run_probe(db: Session, probe: Probe) -> ProbeExecution:
    """执行一次探测（不落库）。"""
    return execute_probe(
        url=probe.url,
        method=probe.method,
        headers=probe_headers(probe),
        body=probe_body(probe),
        timeout_seconds=probe.timeout_seconds,
        rule_specs=build_rule_specs(probe),
        rule_mode=probe.rule_mode,
    )


def record_result(db: Session, probe: Probe, execution: ProbeExecution) -> ProbeResult:
    """写入探测结果并更新探针状态。"""
    result = ProbeResult(
        probe_id=probe.id,
        ok=execution.ok,
        http_status=execution.http_status,
        latency_ms=execution.latency_ms,
        failed_rule_id=execution.evaluation.failed_rule_id if execution.evaluation else None,
        message=execution.message[:1000] if execution.message else None,
        response_snippet=execution.response_snippet,
        created_at=now(),
    )
    db.add(result)

    if execution.ok:
        probe.fail_count = 0
        probe.last_status = "up"
        probe.last_error = None
    else:
        probe.fail_count = (probe.fail_count or 0) + 1
        probe.last_status = "down"
        probe.last_error = execution.message[:500] if execution.message else None

    probe.updated_at = now()
    db.flush()
    # 只保留近期有限条记录，避免历史数据无限增长
    prune_results(db, probe.id, settings.result_keep_count)
    return result


def prune_results(db: Session, probe_id: int, keep: int) -> int:
    """只保留该探针最近 keep 条探测记录，删除更早的记录。返回删除条数。"""
    if keep <= 0:
        return 0
    keep_ids = [
        row.id
        for row in (
            db.query(ProbeResult.id)
            .filter(ProbeResult.probe_id == probe_id)
            .order_by(ProbeResult.id.desc())
            .limit(keep)
            .all()
        )
    ]
    if not keep_ids:
        return 0
    stale = (
        db.query(ProbeResult)
        .filter(ProbeResult.probe_id == probe_id, ProbeResult.id.notin_(keep_ids))
        .all()
    )
    for row in stale:
        db.delete(row)
    db.flush()
    return len(stale)


def prune_all_results(db: Session, keep: int) -> int:
    """对所有探针执行记录裁剪，用于启动时清理历史遗留数据。"""
    total = 0
    probe_ids = [row.id for row in db.query(Probe.id).all()]
    for probe_id in probe_ids:
        total += prune_results(db, probe_id, keep)
    return total


def active_recipients(db: Session, probe_id: int) -> List[str]:
    """探针勾选的收件人（且收件人库条目启用）。"""
    from app.models.settings import Recipient

    rows = (
        db.query(Recipient)
        .join(ProbeRecipient, ProbeRecipient.recipient_id == Recipient.id)
        .filter(
            ProbeRecipient.probe_id == probe_id,
            Recipient.enabled.is_(True),
        )
        .order_by(Recipient.id.asc())
        .all()
    )
    emails = []
    for row in rows:
        try:
            emails.append(sanitize_email(row.email))
        except Exception:
            continue
    return emails


def in_cooldown(db: Session, probe_id: int, cooldown_minutes: int) -> bool:
    """判断该探针是否处于告警冷却期。"""
    if cooldown_minutes <= 0:
        return False
    last = (
        db.query(Alert)
        .filter(Alert.probe_id == probe_id, Alert.status == "sent")
        .order_by(Alert.id.desc())
        .first()
    )
    if last is None:
        return False
    elapsed = (now() - last.created_at).total_seconds()
    return elapsed < cooldown_minutes * 60


def latest_alert(db: Session, probe_id: int) -> Optional[Alert]:
    return (
        db.query(Alert)
        .filter(Alert.probe_id == probe_id)
        .order_by(Alert.id.desc())
        .first()
    )


def build_alert_body(probe: Probe, execution: ProbeExecution, level: str) -> tuple:
    """生成告警邮件标题与正文。"""
    subject = f"[告警] {probe.name} 接口异常 - {probe.url}"
    lines = [
        "接口健康检查告警",
        "=" * 56,
        f"探针名称: {probe.name}",
        f"目标地址: {probe.method} {probe.url}",
        f"告警级别: {level}",
        f"告警时间: {now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"HTTP 状态: {execution.http_status if execution.http_status is not None else '-'}",
        f"响应耗时: {execution.latency_ms} ms" if execution.latency_ms is not None else "响应耗时: -",
        f"失败原因: {execution.message}",
        f"连续失败次数: {probe.fail_count}",
    ]
    if execution.response_snippet:
        lines.extend(["", "响应摘要:", execution.response_snippet[:500]])
    lines.extend(["", "请尽快排查服务状态。"])
    return subject, "\n".join(lines)
