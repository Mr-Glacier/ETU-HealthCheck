# -*- coding: utf-8 -*-
"""JSON API 路由。

安全约定：
- 所有查询使用 SQLAlchemy 参数化表达式，排序字段走 Literal 白名单。
- 所有写操作强制 CSRF 校验。
- 不提供任何可执行自定义 SQL 的接口。
"""

import json
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import get_db
from app.core.deps import require_csrf, require_user
from app.core.security import SecurityError, sanitize_email, sanitize_headers
from app.models.alert import Alert
from app.models.probe import Probe, ProbeRecipient, ProbeResult, ProbeRule
from app.models.settings import AuditLog, Recipient, SmtpSource, UrlAllowlist
from app.schemas.probe import (
    AlertListOut,
    AlertOut,
    AllowlistIn,
    AllowlistOut,
    LoginRequest,
    LoginResponse,
    PasswordChangeRequest,
    ProbeCreate,
    ProbeListOut,
    ProbeOut,
    ProbeTestResponse,
    ProbeUpdate,
    RecipientCreate,
    RecipientOut,
    RecipientUpdate,
    ResultListOut,
    ResultOut,
    RuleCreate,
    RuleOut,
    RuleTestRequest,
    RuleTestResponse,
    RuleUpdate,
    SmtpSourceIn,
    SmtpSourceOut,
    SmtpSourceUpdate,
)
from app.services import probes as probe_service
from app.services.rule_engine import evaluate_rules

router = APIRouter(prefix="/api", tags=["api"])

# 排序白名单：只允许映射到已知列，杜绝 order_by 注入
SortKey = Literal["name", "last_status", "created_at", "updated_at"]
SORT_COLUMNS = {
    "name": Probe.name,
    "last_status": Probe.last_status,
    "created_at": Probe.created_at,
    "updated_at": Probe.updated_at,
}


def _iso(value) -> Optional[str]:
    return value.isoformat(sep=" ", timespec="seconds") if value else None


def _audit(db: Session, username: str, action: str, target_type: str, target_id, detail=None) -> None:
    db.add(
        AuditLog(
            username=username,
            action=action,
            target_type=target_type,
            target_id=target_id,
            detail_json=json.dumps(detail, ensure_ascii=False) if detail else None,
            created_at=probe_service.now(),
        )
    )


def _probe_out(probe: Probe) -> ProbeOut:
    try:
        headers = json.loads(probe.headers_json or "{}")
    except (ValueError, TypeError):
        headers = {}
    body = None
    if probe.body_json:
        try:
            body = json.loads(probe.body_json)
        except (ValueError, TypeError):
            body = probe.body_json
    source_name = probe.smtp_source.name if probe.smtp_source is not None else None
    return ProbeOut(
        id=probe.id,
        name=probe.name,
        url=probe.url,
        method=probe.method,
        headers=headers if isinstance(headers, dict) else {},
        body=body,
        rule_mode=probe.rule_mode,
        interval_seconds=probe.interval_seconds,
        timeout_seconds=probe.timeout_seconds,
        enabled=probe.enabled,
        fail_threshold=probe.fail_threshold,
        recovery_threshold=probe.recovery_threshold,
        cooldown_minutes=probe.cooldown_minutes,
        smtp_source_id=probe.smtp_source_id,
        smtp_source_name=source_name,
        recipient_ids=[link.recipient_id for link in probe.recipient_links],
        recipient_emails=[
            link.recipient.email
            for link in probe.recipient_links
            if link.recipient is not None
        ],
        last_status=probe.last_status,
        last_error=probe.last_error,
        fail_count=probe.fail_count,
        created_at=_iso(probe.created_at),
        updated_at=_iso(probe.updated_at),
    )


def _rule_out(rule: ProbeRule) -> RuleOut:
    expected = None
    if rule.expected_json is not None:
        try:
            expected = json.loads(rule.expected_json)
        except (ValueError, TypeError):
            expected = rule.expected_json
    return RuleOut(
        id=rule.id,
        probe_id=rule.probe_id,
        target_type=rule.target_type,
        path=rule.path,
        operator=rule.operator,
        expected=expected,
        severity=rule.severity,
        enabled=rule.enabled,
        sort_order=rule.sort_order,
    )


def get_probe_or_404(db: Session, probe_id: int) -> Probe:
    probe = db.query(Probe).filter(Probe.id == probe_id).first()
    if probe is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="探针不存在")
    return probe


# --------------------------------------------------------------------------
# 认证
# --------------------------------------------------------------------------
@router.post("/auth/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    from app.core.deps import (
        clear_login_failures,
        is_login_locked,
        register_login_failure,
    )
    from app.core.security import verify_password
    from app.models.settings import User

    ip = request.client.host if request.client else "unknown"
    if is_login_locked(
        payload.username, ip, settings.login_max_attempts, settings.login_lock_seconds
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="登录失败次数过多，请稍后再试",
        )

    user = db.query(User).filter(User.username == payload.username).first()
    if user is None or not user.is_active or not verify_password(user.password_hash, payload.password):
        register_login_failure(payload.username, ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

    clear_login_failures(payload.username, ip)
    request.session["user"] = {"username": user.username}
    request.session["csrf_token"] = _new_csrf_token()
    return LoginResponse(username=user.username, authenticated=True)


def _new_csrf_token() -> str:
    import secrets

    return secrets.token_urlsafe(32)


@router.post("/auth/logout")
def logout(request: Request, user: dict = Depends(require_user)):
    request.session.clear()
    return {"authenticated": False}


@router.get("/auth/me", response_model=LoginResponse)
def me(user: dict = Depends(require_user)):
    return LoginResponse(username=user.get("username", ""), authenticated=True)


@router.post("/auth/password")
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    """修改当前登录用户的密码。"""
    from app.core.security import hash_password, verify_password
    from app.models.settings import User

    if payload.new_password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="两次输入的新密码不一致"
        )

    row = db.query(User).filter(User.username == user.get("username")).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="用户不存在")
    if not verify_password(row.password_hash, payload.old_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="原密码不正确"
        )
    if verify_password(row.password_hash, payload.new_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="新密码不能与原密码相同"
        )

    row.password_hash = hash_password(payload.new_password)
    _audit(db, row.username, "user.password.change", "user", row.id)
    db.commit()
    # 修改密码后使旧会话失效，强制重新登录
    request.session.clear()
    return {"changed": True}


# --------------------------------------------------------------------------
# 探针
# --------------------------------------------------------------------------
@router.get("/probes", response_model=ProbeListOut)
def list_probes(
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    status_filter: Optional[Literal["unknown", "up", "down", "degraded"]] = Query(
        default=None, alias="status"
    ),
    keyword: Optional[str] = Query(default=None, max_length=128),
    enabled: Optional[bool] = Query(default=None),
    sort: SortKey = "created_at",
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
):
    stmt = db.query(Probe)
    if status_filter:
        stmt = stmt.filter(Probe.last_status == status_filter)
    if enabled is not None:
        stmt = stmt.filter(Probe.enabled.is_(enabled))
    if keyword:
        # 参数化 + 自动转义 % 和 _，避免 LIKE 通配符滥用
        escaped = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        stmt = stmt.filter(
            or_(
                Probe.name.like(f"%{escaped}%", escape="\\"),
                Probe.url.like(f"%{escaped}%", escape="\\"),
            )
        )

    total = stmt.count()
    rows = (
        stmt.order_by(SORT_COLUMNS[sort].asc())
        .offset((page - 1) * size)
        .limit(size)
        .all()
    )
    return ProbeListOut(
        items=[_probe_out(p) for p in rows], page=page, size=size, total=total
    )


def _apply_recipients(db: Session, probe: Probe, recipient_ids: List[int]) -> None:
    """把探针勾选的收件人集合替换为给定列表。"""
    if recipient_ids is None:
        return
    valid_ids = set(
        row.id
        for row in db.query(Recipient).filter(Recipient.id.in_(recipient_ids or [])).all()
    )
    unknown = [rid for rid in (recipient_ids or []) if rid not in valid_ids]
    if unknown:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"收件人不存在: {', '.join(str(i) for i in unknown)}",
        )

    for link in list(probe.recipient_links):
        db.delete(link)
    db.flush()
    ts = probe_service.now()
    for rid in sorted(valid_ids):
        db.add(
            ProbeRecipient(
                probe_id=probe.id, recipient_id=rid, created_at=ts
            )
        )
    db.flush()


def _replace_rules(db: Session, probe: Probe, rules: List[RuleCreate]) -> None:
    """用给定规则集合替换探针的现有规则。"""
    for rule in list(probe.rules):
        db.delete(rule)
    db.flush()
    for index, item in enumerate(rules or []):
        rule = _build_rule_from_payload(item, probe.id)
        rule.sort_order = index
        db.add(rule)
    db.flush()


@router.post("/probes", response_model=ProbeOut, status_code=status.HTTP_201_CREATED)
def create_probe(
    payload: ProbeCreate,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    exists = db.query(Probe).filter(Probe.name == payload.name).first()
    if exists is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="探针名称已存在")

    try:
        url = probe_service.validate_url(db, payload.url)
        headers = sanitize_headers(payload.headers)
    except SecurityError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if payload.smtp_source_id is not None:
        _get_smtp_source_or_404(db, payload.smtp_source_id)

    ts = probe_service.now()
    probe = Probe(
        name=payload.name,
        url=url,
        method=payload.method,
        headers_json=json.dumps(headers, ensure_ascii=False),
        body_json=json.dumps(payload.body, ensure_ascii=False) if payload.body is not None else None,
        rule_mode=payload.rule_mode,
        interval_seconds=payload.interval_seconds,
        timeout_seconds=payload.timeout_seconds,
        enabled=payload.enabled,
        fail_threshold=payload.fail_threshold,
        recovery_threshold=payload.recovery_threshold,
        cooldown_minutes=payload.cooldown_minutes,
        smtp_source_id=payload.smtp_source_id,
        created_at=ts,
        updated_at=ts,
    )
    db.add(probe)
    db.flush()
    _apply_recipients(db, probe, payload.recipient_ids)
    _replace_rules(db, probe, payload.rules)
    _audit(db, user["username"], "probe.create", "probe", probe.id, {"name": probe.name})
    db.commit()
    db.refresh(probe)
    return _probe_out(probe)


@router.get("/probes/{probe_id}", response_model=ProbeOut)
def get_probe(probe_id: int, db: Session = Depends(get_db), user: dict = Depends(require_user)):
    return _probe_out(get_probe_or_404(db, probe_id))


@router.patch("/probes/{probe_id}", response_model=ProbeOut)
def update_probe(
    probe_id: int,
    payload: ProbeUpdate,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    probe = get_probe_or_404(db, probe_id)
    data = payload.model_dump(exclude_unset=True)

    if "name" in data and data["name"] != probe.name:
        dup = db.query(Probe).filter(Probe.name == data["name"]).first()
        if dup is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="探针名称已存在")

    if "url" in data:
        try:
            data["url"] = probe_service.validate_url(db, data["url"])
        except SecurityError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if "headers" in data:
        try:
            data["headers_json"] = json.dumps(
                sanitize_headers(data.pop("headers")), ensure_ascii=False
            )
        except SecurityError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if "body" in data:
        data["body_json"] = (
            json.dumps(data.pop("body"), ensure_ascii=False) if data["body"] is not None else None
        )

    if "smtp_source_id" in data:
        source_id = data["smtp_source_id"]
        if source_id is not None:
            _get_smtp_source_or_404(db, source_id)
        data["smtp_source_id"] = source_id

    recipient_ids = data.pop("recipient_ids", None)
    # 规则保留原始模型对象，便于复用校验逻辑
    data.pop("rules", None)
    rules = payload.rules if "rules" in payload.model_fields_set else None

    for key, value in data.items():
        setattr(probe, key, value)
    probe.updated_at = probe_service.now()
    if recipient_ids is not None:
        _apply_recipients(db, probe, recipient_ids)
    if rules is not None:
        _replace_rules(db, probe, rules)
    _audit(db, user["username"], "probe.update", "probe", probe.id)
    db.commit()
    db.refresh(probe)
    return _probe_out(probe)


@router.delete("/probes/{probe_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_probe(
    probe_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    probe = get_probe_or_404(db, probe_id)
    db.delete(probe)
    _audit(db, user["username"], "probe.delete", "probe", probe_id)
    db.commit()
    return None


@router.post("/probes/{probe_id}/enable", response_model=ProbeOut)
def enable_probe(
    probe_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    probe = get_probe_or_404(db, probe_id)
    probe.enabled = True
    probe.updated_at = probe_service.now()
    db.commit()
    db.refresh(probe)
    return _probe_out(probe)


@router.post("/probes/{probe_id}/disable", response_model=ProbeOut)
def disable_probe(
    probe_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    probe = get_probe_or_404(db, probe_id)
    probe.enabled = False
    probe.updated_at = probe_service.now()
    db.commit()
    db.refresh(probe)
    return _probe_out(probe)


@router.post("/probes/{probe_id}/test", response_model=ProbeTestResponse)
def test_probe(
    probe_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    """立即执行一次探测，不写入结果表。"""
    probe = get_probe_or_404(db, probe_id)
    execution = probe_service.run_probe(db, probe)
    outcomes = []
    if execution.evaluation:
        outcomes = [
            {
                "rule_id": o.rule_id,
                "target_type": o.target_type,
                "path": o.path,
                "operator": o.operator,
                "expected": o.expected,
                "actual": o.actual,
                "found": o.found,
                "passed": o.passed,
                "severity": o.severity,
                "message": o.message,
            }
            for o in execution.evaluation.outcomes
        ]
    return ProbeTestResponse(
        ok=execution.ok,
        http_status=execution.http_status,
        latency_ms=execution.latency_ms,
        matched=execution.matched,
        message=execution.message,
        rules=outcomes,
        response_snippet=execution.response_snippet,
    )


@router.get("/probes/{probe_id}/stats")
def probe_stats(
    probe_id: int, db: Session = Depends(get_db), user: dict = Depends(require_user)
):
    probe = get_probe_or_404(db, probe_id)
    rows = (
        db.query(ProbeResult)
        .filter(ProbeResult.probe_id == probe_id)
        .order_by(ProbeResult.id.desc())
        .limit(settings.result_keep_count)
        .all()
    )
    total = len(rows)
    ok_count = sum(1 for r in rows if r.ok)
    latencies = sorted(r.latency_ms for r in rows if r.latency_ms is not None)
    p95 = latencies[int(len(latencies) * 0.95)] if latencies else None
    avg = int(sum(latencies) / len(latencies)) if latencies else None
    return {
        "probe_id": probe.id,
        "sample_size": total,
        "success_rate": round(ok_count / total, 4) if total else None,
        "avg_latency_ms": avg,
        "p95_latency_ms": p95,
        "fail_count": probe.fail_count,
        "last_status": probe.last_status,
    }


# --------------------------------------------------------------------------
# 规则
# --------------------------------------------------------------------------
@router.get("/probes/{probe_id}/rules", response_model=List[RuleOut])
def list_rules(
    probe_id: int, db: Session = Depends(get_db), user: dict = Depends(require_user)
):
    get_probe_or_404(db, probe_id)
    rows = (
        db.query(ProbeRule)
        .filter(ProbeRule.probe_id == probe_id)
        .order_by(ProbeRule.sort_order.asc(), ProbeRule.id.asc())
        .all()
    )
    return [_rule_out(r) for r in rows]


def _build_rule_from_payload(payload: RuleCreate, probe_id: int) -> ProbeRule:
    if payload.target_type in ("json_path", "header") and not payload.path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{payload.target_type} 类型规则必须填写 path",
        )
    return ProbeRule(
        probe_id=probe_id,
        target_type=payload.target_type,
        operator=payload.operator,
        path=payload.path,
        expected_json=(
            json.dumps(payload.expected, ensure_ascii=False)
            if payload.expected is not None
            else None
        ),
        severity=payload.severity,
        enabled=payload.enabled,
        sort_order=payload.sort_order,
        created_at=probe_service.now(),
    )


@router.post("/probes/{probe_id}/rules", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    probe_id: int,
    payload: RuleCreate,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    get_probe_or_404(db, probe_id)
    rule = _build_rule_from_payload(payload, probe_id)
    db.add(rule)
    db.flush()
    _audit(db, user["username"], "rule.create", "rule", rule.id)
    db.commit()
    db.refresh(rule)
    return _rule_out(rule)


@router.patch("/rules/{rule_id}", response_model=RuleOut)
def update_rule(
    rule_id: int,
    payload: RuleUpdate,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    rule = db.query(ProbeRule).filter(ProbeRule.id == rule_id).first()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="规则不存在")

    data = payload.model_dump(exclude_unset=True)
    if "expected" in data:
        rule.expected_json = (
            json.dumps(data.pop("expected"), ensure_ascii=False)
            if data["expected"] is not None
            else None
        )
    for key, value in data.items():
        setattr(rule, key, value)

    target = rule.target_type
    if target in ("json_path", "header") and not rule.path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"{target} 类型规则必须填写 path"
        )
    _audit(db, user["username"], "rule.update", "rule", rule.id)
    db.commit()
    db.refresh(rule)
    return _rule_out(rule)


@router.put("/probes/{probe_id}/rules", response_model=List[RuleOut])
def replace_rules(
    probe_id: int,
    payload: List[RuleCreate],
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    """整体替换探针的规则集合（页面化配置规则）。"""
    probe = get_probe_or_404(db, probe_id)
    _replace_rules(db, probe, payload)
    _audit(db, user["username"], "rule.replace", "probe", probe.id)
    db.commit()
    db.refresh(probe)
    return [
        _rule_out(r)
        for r in sorted(probe.rules, key=lambda x: (x.sort_order, x.id))
    ]


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    rule = db.query(ProbeRule).filter(ProbeRule.id == rule_id).first()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="规则不存在")
    db.delete(rule)
    _audit(db, user["username"], "rule.delete", "rule", rule_id)
    db.commit()
    return None


@router.post("/rules/validate")
def validate_rule(payload: RuleCreate, user: dict = Depends(require_user)):
    """仅校验规则结构合法性，不落库。"""
    if payload.target_type in ("json_path", "header") and not payload.path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{payload.target_type} 类型规则必须填写 path",
        )
    if payload.target_type == "json_path" and payload.path:
        from app.services.rule_engine import parse_json_path, RuleError

        try:
            parse_json_path(payload.path)
        except RuleError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return {"valid": True}


@router.post("/probes/{probe_id}/rules/test", response_model=RuleTestResponse)
def test_rules(
    probe_id: int,
    payload: RuleTestRequest,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
):
    """用样例响应验证规则集，返回逐条命中结果。"""
    probe = get_probe_or_404(db, probe_id)
    specs = probe_service.build_rule_specs(probe)
    context = {
        "status_code": payload.sample_status,
        "latency_ms": payload.sample_latency_ms,
        "headers": payload.sample_headers,
        "body_text": (
            json.dumps(payload.sample_body, ensure_ascii=False)
            if payload.sample_body is not None
            else ""
        ),
        "body_json": payload.sample_body,
    }
    result = evaluate_rules(specs, probe.rule_mode, context)
    return RuleTestResponse(
        matched=result.matched,
        mode=result.mode,
        rules=[
            {
                "rule_id": o.rule_id,
                "target_type": o.target_type,
                "path": o.path,
                "operator": o.operator,
                "expected": o.expected,
                "actual": o.actual,
                "found": o.found,
                "passed": o.passed,
                "severity": o.severity,
                "message": o.message,
            }
            for o in result.outcomes
        ],
    )


# --------------------------------------------------------------------------
# 结果
# --------------------------------------------------------------------------
@router.get("/probes/{probe_id}/results", response_model=ResultListOut)
def list_results(
    probe_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    limit: int = Query(default=settings.result_keep_count, ge=1, le=200),
    only_failed: bool = Query(default=False),
):
    get_probe_or_404(db, probe_id)
    stmt = db.query(ProbeResult).filter(ProbeResult.probe_id == probe_id)
    if only_failed:
        stmt = stmt.filter(ProbeResult.ok.is_(False))
    total = stmt.count()
    rows = stmt.order_by(ProbeResult.id.desc()).limit(limit).all()
    return ResultListOut(
        items=[
            ResultOut(
                id=r.id,
                probe_id=r.probe_id,
                ok=r.ok,
                http_status=r.http_status,
                latency_ms=r.latency_ms,
                failed_rule_id=r.failed_rule_id,
                message=r.message,
                response_snippet=r.response_snippet,
                created_at=_iso(r.created_at),
            )
            for r in rows
        ],
        total=total,
    )


@router.get("/results/{result_id}", response_model=ResultOut)
def get_result(
    result_id: int, db: Session = Depends(get_db), user: dict = Depends(require_user)
):
    row = db.query(ProbeResult).filter(ProbeResult.id == result_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="结果不存在")
    return ResultOut(
        id=row.id,
        probe_id=row.probe_id,
        ok=row.ok,
        http_status=row.http_status,
        latency_ms=row.latency_ms,
        failed_rule_id=row.failed_rule_id,
        message=row.message,
        response_snippet=row.response_snippet,
        created_at=_iso(row.created_at),
    )


# --------------------------------------------------------------------------
# 告警
# --------------------------------------------------------------------------
@router.get("/alerts", response_model=AlertListOut)
def list_alerts(
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    probe_id: Optional[int] = Query(default=None),
    level: Optional[Literal["critical", "warning", "info", "recovery"]] = Query(default=None),
    alert_status: Optional[Literal["pending", "sent", "failed", "suppressed"]] = Query(
        default=None, alias="status"
    ),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
):
    stmt = db.query(Alert)
    if probe_id is not None:
        stmt = stmt.filter(Alert.probe_id == probe_id)
    if level:
        stmt = stmt.filter(Alert.level == level)
    if alert_status:
        stmt = stmt.filter(Alert.status == alert_status)

    total = stmt.count()
    rows = (
        stmt.order_by(Alert.id.desc()).offset((page - 1) * size).limit(size).all()
    )
    names = {p.id: p.name for p in db.query(Probe).all()}
    return AlertListOut(
        items=[
            AlertOut(
                id=a.id,
                probe_id=a.probe_id,
                probe_name=names.get(a.probe_id),
                level=a.level,
                status=a.status,
                message=a.message,
                recipients=a.recipients,
                mail_error=a.mail_error,
                created_at=_iso(a.created_at),
            )
            for a in rows
        ],
        page=page,
        size=size,
        total=total,
    )


@router.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(
    alert_id: int, db: Session = Depends(get_db), user: dict = Depends(require_user)
):
    row = db.query(Alert).filter(Alert.id == alert_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    probe = db.query(Probe).filter(Probe.id == row.probe_id).first()
    return AlertOut(
        id=row.id,
        probe_id=row.probe_id,
        probe_name=probe.name if probe else None,
        level=row.level,
        status=row.status,
        message=row.message,
        recipients=row.recipients,
        mail_error=row.mail_error,
        created_at=_iso(row.created_at),
    )


@router.post("/alerts/{alert_id}/resend", response_model=AlertOut)
def resend_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    from app.services.mailer import MailError, send_mail

    row = db.query(Alert).filter(Alert.id == alert_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    probe = db.query(Probe).filter(Probe.id == row.probe_id).first()
    if probe is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="探针不存在")

    recipients = [r.strip() for r in row.recipients.split(",") if r.strip()]
    try:
        send_mail(
            db,
            recipients,
            f"[重发] {probe.name} 接口异常",
            row.message,
            source_id=probe.smtp_source_id,
        )
    except MailError as exc:
        row.status = "failed"
        row.mail_error = str(exc)[:500]
        db.commit()
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    row.status = "sent"
    row.mail_error = None
    db.commit()
    db.refresh(row)
    return AlertOut(
        id=row.id,
        probe_id=row.probe_id,
        probe_name=probe.name,
        level=row.level,
        status=row.status,
        message=row.message,
        recipients=row.recipients,
        mail_error=row.mail_error,
        created_at=_iso(row.created_at),
    )


@router.post("/alerts/{alert_id}/ack", response_model=AlertOut)
def ack_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    row = db.query(Alert).filter(Alert.id == alert_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    row.status = "suppressed"
    db.commit()
    db.refresh(row)
    return AlertOut(
        id=row.id,
        probe_id=row.probe_id,
        level=row.level,
        status=row.status,
        message=row.message,
        recipients=row.recipients,
        mail_error=row.mail_error,
        created_at=_iso(row.created_at),
    )


# --------------------------------------------------------------------------
# 收件人库
# --------------------------------------------------------------------------
@router.get("/settings/recipients", response_model=List[RecipientOut])
def list_recipients(
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    keyword: Optional[str] = Query(default=None, max_length=128),
):
    stmt = db.query(Recipient)
    if keyword:
        escaped = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        stmt = stmt.filter(Recipient.email.like(f"%{escaped}%", escape="\\"))
    rows = stmt.order_by(Recipient.id.asc()).all()
    return [
        RecipientOut(
            id=r.id,
            name=r.name,
            email=r.email,
            enabled=r.enabled,
            created_at=_iso(r.created_at),
        )
        for r in rows
    ]


@router.post(
    "/settings/recipients",
    response_model=RecipientOut,
    status_code=status.HTTP_201_CREATED,
)
def add_recipient(
    payload: RecipientCreate,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    try:
        email = sanitize_email(payload.email)
    except SecurityError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    exists = db.query(Recipient).filter(Recipient.email == email).first()
    if exists is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="该邮箱已存在")

    row = Recipient(
        name=payload.name,
        email=email,
        enabled=payload.enabled,
        created_at=probe_service.now(),
    )
    db.add(row)
    db.flush()
    _audit(db, user["username"], "recipient.create", "recipient", row.id, {"email": email})
    db.commit()
    db.refresh(row)
    return RecipientOut(
        id=row.id,
        name=row.name,
        email=row.email,
        enabled=row.enabled,
        created_at=_iso(row.created_at),
    )


@router.patch("/settings/recipients/{recipient_id}", response_model=RecipientOut)
def update_recipient(
    recipient_id: int,
    payload: RecipientUpdate,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    row = db.query(Recipient).filter(Recipient.id == recipient_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="收件人不存在")

    data = payload.model_dump(exclude_unset=True)
    if "email" in data and data["email"] is not None:
        try:
            email = sanitize_email(data["email"])
        except SecurityError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        dup = (
            db.query(Recipient)
            .filter(Recipient.email == email, Recipient.id != recipient_id)
            .first()
        )
        if dup is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="该邮箱已存在")
        data["email"] = email

    for key, value in data.items():
        setattr(row, key, value)
    _audit(db, user["username"], "recipient.update", "recipient", row.id)
    db.commit()
    db.refresh(row)
    return RecipientOut(
        id=row.id,
        name=row.name,
        email=row.email,
        enabled=row.enabled,
        created_at=_iso(row.created_at),
    )


@router.delete("/settings/recipients/{recipient_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_recipient(
    recipient_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    row = db.query(Recipient).filter(Recipient.id == recipient_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="收件人不存在")
    db.delete(row)
    db.commit()
    return None


@router.get("/probes/{probe_id}/recipients", response_model=List[RecipientOut])
def list_probe_recipients(
    probe_id: int, db: Session = Depends(get_db), user: dict = Depends(require_user)
):
    """探针当前勾选的收件人。"""
    get_probe_or_404(db, probe_id)
    rows = (
        db.query(Recipient)
        .join(ProbeRecipient, ProbeRecipient.recipient_id == Recipient.id)
        .filter(ProbeRecipient.probe_id == probe_id)
        .order_by(Recipient.id.asc())
        .all()
    )
    return [
        RecipientOut(
            id=r.id,
            name=r.name,
            email=r.email,
            enabled=r.enabled,
            created_at=_iso(r.created_at),
        )
        for r in rows
    ]


@router.put("/probes/{probe_id}/recipients", response_model=List[RecipientOut])
def set_probe_recipients(
    probe_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    """整体替换探针勾选的收件人列表。"""
    probe = get_probe_or_404(db, probe_id)
    ids = (payload or {}).get("recipient_ids")
    if ids is None or not isinstance(ids, list):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="recipient_ids 必须是数组"
        )
    _apply_recipients(db, probe, [int(i) for i in ids])
    _audit(db, user["username"], "probe.recipients.set", "probe", probe.id)
    db.commit()
    db.refresh(probe)
    return list_probe_recipients(probe_id, db, user)


# --------------------------------------------------------------------------
# 系统设置
# --------------------------------------------------------------------------
def _get_smtp_source_or_404(db: Session, source_id: int) -> SmtpSource:
    row = db.query(SmtpSource).filter(SmtpSource.id == source_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SMTP 源不存在")
    return row


def _smtp_source_out(row: SmtpSource) -> SmtpSourceOut:
    return SmtpSourceOut(
        id=row.id,
        name=row.name,
        host=row.host,
        port=row.port,
        username=row.username,
        password="********",
        use_ssl=row.use_ssl,
        from_addr=row.from_addr,
        enabled=row.enabled,
        has_password=bool(row.password_enc),
        updated_at=_iso(row.updated_at),
    )


@router.get("/settings/smtp-sources", response_model=List[SmtpSourceOut])
def list_smtp_sources(
    db: Session = Depends(get_db), user: dict = Depends(require_user)
):
    rows = db.query(SmtpSource).order_by(SmtpSource.id.asc()).all()
    return [_smtp_source_out(r) for r in rows]


@router.post(
    "/settings/smtp-sources",
    response_model=SmtpSourceOut,
    status_code=status.HTTP_201_CREATED,
)
def add_smtp_source(
    payload: SmtpSourceIn,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    from app.core.security import encrypt_secret

    exists = db.query(SmtpSource).filter(SmtpSource.name == payload.name).first()
    if exists is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="SMTP 源名称已存在")

    if not payload.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="首次配置必须提供 SMTP 密码"
        )

    ts = probe_service.now()
    row = SmtpSource(
        name=payload.name,
        host=payload.host,
        port=payload.port,
        username=payload.username,
        password_enc=encrypt_secret(payload.password),
        use_ssl=payload.use_ssl,
        from_addr=payload.from_addr,
        enabled=payload.enabled,
        created_at=ts,
        updated_at=ts,
    )
    db.add(row)
    db.flush()
    _audit(db, user["username"], "smtp_source.create", "smtp_source", row.id, {"name": row.name})
    db.commit()
    db.refresh(row)
    return _smtp_source_out(row)


@router.patch("/settings/smtp-sources/{source_id}", response_model=SmtpSourceOut)
def update_smtp_source(
    source_id: int,
    payload: SmtpSourceUpdate,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    from app.core.security import encrypt_secret

    row = _get_smtp_source_or_404(db, source_id)
    data = payload.model_dump(exclude_unset=True)

    if "name" in data and data["name"] != row.name:
        dup = db.query(SmtpSource).filter(SmtpSource.name == data["name"]).first()
        if dup is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="SMTP 源名称已存在")

    password = data.pop("password", None)
    if password:
        row.password_enc = encrypt_secret(password)

    for key, value in data.items():
        setattr(row, key, value)
    row.updated_at = probe_service.now()
    _audit(db, user["username"], "smtp_source.update", "smtp_source", row.id)
    db.commit()
    db.refresh(row)
    return _smtp_source_out(row)


@router.delete("/settings/smtp-sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_smtp_source(
    source_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    row = _get_smtp_source_or_404(db, source_id)
    db.delete(row)
    db.commit()
    return None


@router.post("/settings/smtp-sources/{source_id}/test")
def test_smtp_source(
    source_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    """用指定 SMTP 源发送测试邮件。"""
    from app.services.mailer import MailError, send_mail

    _get_smtp_source_or_404(db, source_id)
    address = (payload or {}).get("email", "")
    try:
        address = sanitize_email(address)
    except SecurityError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        send_mail(
            db,
            [address],
            "接口健康检查 测试邮件",
            "这是一封测试邮件，收到即表示 SMTP 配置正确。",
            source_id=source_id,
        )
    except MailError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))
    return {"sent": True, "to": address}


@router.get("/settings/smtp", response_model=SmtpSourceOut)
def get_smtp(db: Session = Depends(get_db), user: dict = Depends(require_user)):
    """兼容旧接口：返回第一个启用的 SMTP 源。"""
    row = (
        db.query(SmtpSource)
        .filter(SmtpSource.enabled.is_(True))
        .order_by(SmtpSource.id.asc())
        .first()
    )
    if row is None:
        row = db.query(SmtpSource).order_by(SmtpSource.id.asc()).first()
    if row is None:
        return SmtpSourceOut(
            id=0,
            name="默认",
            host=settings.smtp_host or "",
            port=settings.smtp_port,
            username=settings.smtp_user or "",
            password="********",
            use_ssl=settings.smtp_port == 465,
            from_addr=settings.smtp_from or settings.smtp_user or "",
            enabled=True,
            has_password=False,
        )
    return _smtp_source_out(row)


@router.post("/settings/smtp/test")
def test_smtp(
    payload: dict,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    """用默认（首个启用的）SMTP 源发送测试邮件。"""
    from app.services.mailer import MailError, send_mail

    address = (payload or {}).get("email", "")
    try:
        address = sanitize_email(address)
    except SecurityError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        send_mail(db, [address], "接口健康检查 测试邮件", "这是一封测试邮件，收到即表示 SMTP 配置正确。")
    except MailError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))
    return {"sent": True, "to": address}


@router.get("/settings/allowlist", response_model=List[AllowlistOut])
def list_allowlist(db: Session = Depends(get_db), user: dict = Depends(require_user)):
    rows = db.query(UrlAllowlist).order_by(UrlAllowlist.id.asc()).all()
    return [
        AllowlistOut(id=r.id, pattern=r.pattern, enabled=r.enabled) for r in rows
    ]


@router.post(
    "/settings/allowlist", response_model=AllowlistOut, status_code=status.HTTP_201_CREATED
)
def add_allowlist(
    payload: AllowlistIn,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    pattern = payload.pattern.strip().lower()
    if pattern.startswith("*."):
        if len(pattern) <= 3 or "." not in pattern[2:]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="通配符格式非法"
            )
    elif "." not in pattern:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="请填写完整域名或 *.域名 形式"
        )

    exists = db.query(UrlAllowlist).filter(UrlAllowlist.pattern == pattern).first()
    if exists is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="该域名已存在")

    row = UrlAllowlist(
        pattern=pattern, enabled=True, created_at=probe_service.now()
    )
    db.add(row)
    db.flush()
    _audit(db, user["username"], "allowlist.create", "allowlist", row.id, {"pattern": pattern})
    db.commit()
    db.refresh(row)
    return AllowlistOut(id=row.id, pattern=row.pattern, enabled=row.enabled)


@router.delete("/settings/allowlist/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_allowlist(
    item_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    row = db.query(UrlAllowlist).filter(UrlAllowlist.id == item_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="白名单条目不存在")
    db.delete(row)
    db.commit()
    return None


@router.get("/settings/scheduler")
def scheduler_status(user: dict = Depends(require_user)):
    from app.services.scheduler import list_jobs

    return {"jobs": list_jobs()}


@router.post("/settings/scheduler/reload")
def scheduler_reload(
    db: Session = Depends(get_db),
    user: dict = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    from app.services.scheduler import reload_all

    count = reload_all()
    return {"reloaded": count}
