# -*- coding: utf-8 -*-
"""SSR 页面路由（服务端渲染 + Jinja2）。"""

from pathlib import Path

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import get_db
from app.core.deps import current_user, is_login_locked, register_login_failure
from app.core.security import verify_password
from app.models.alert import Alert
from app.models.probe import Probe, ProbeRecipient, ProbeResult, ProbeRule
from app.models.settings import Recipient, SmtpSource, UrlAllowlist, User

router = APIRouter(tags=["pages"])

# 模板目录基于文件位置定位，不依赖进程工作目录
TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"

templates = None


def get_templates():
    global templates
    if templates is None:
        from fastapi.templating import Jinja2Templates

        templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
        templates.env.globals["app_name"] = "接口健康检查"
    return templates


def render(request: Request, template: str, status_code: int = 200, **extra):
    """渲染模板。Starlette 0.50 起要求 request 作为第一个参数。"""
    return get_templates().TemplateResponse(
        request=request,
        name=template,
        context=_ctx(request, **extra),
        status_code=status_code,
    )


def _ctx(request: Request, **extra) -> dict:
    base = {
        "request": request,
        "user": current_user(request),
        "csrf_token": _ensure_csrf(request),
        "static_version": _static_version(),
        "active_nav": extra.pop("active_nav", _guess_active_nav(request)),
    }
    base.update(extra)
    return base


def _guess_active_nav(request: Request) -> str:
    """按当前路径推断导航高亮项。"""
    path = request.url.path
    if path.startswith("/probes"):
        return "probes"
    if path.startswith("/alerts"):
        return "alerts"
    if path.startswith("/settings"):
        return "settings"
    return "dashboard"


def _static_version() -> str:
    """静态资源版本号：取 app.js/app.css 的修改时间戳，用于缓存失效。"""
    static_dir = Path(__file__).resolve().parent.parent / "static"
    stamps = []
    for name in ("app.js", "app.css"):
        path = static_dir / name
        try:
            stamps.append(str(int(path.stat().st_mtime)))
        except OSError:
            continue
    return "-".join(stamps) or "0"


def _ensure_csrf(request: Request) -> str:
    """确保会话中已存在 CSRF Token，未登录时也会签发以便登录表单使用。"""
    import secrets

    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if current_user(request):
        return RedirectResponse("/", status_code=302)
    return render(request, "login.html", error=None)


@router.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    from app.core.deps import clear_login_failures

    # 登录表单同样校验 CSRF，防止登录 CSRF（强制受害者登录到攻击者账号）
    expected = request.session.get("csrf_token")
    if not expected or csrf_token != expected:
        return render(request, "login.html", status_code=403, error="会话已过期，请重试")

    ip = request.client.host if request.client else "unknown"
    if is_login_locked(
        username, ip, settings.login_max_attempts, settings.login_lock_seconds
    ):
        return render(request, "login.html", status_code=429, error="登录失败次数过多，请稍后再试")

    user = db.query(User).filter(User.username == username).first()
    if user is None or not user.is_active or not verify_password(user.password_hash, password):
        register_login_failure(username, ip)
        return render(request, "login.html", status_code=401, error="用户名或密码错误")

    import secrets

    clear_login_failures(username, ip)
    request.session["user"] = {"username": user.username}
    request.session["csrf_token"] = secrets.token_urlsafe(32)
    return RedirectResponse("/", status_code=302)


@router.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=302)


def _require_login(request: Request):
    if not current_user(request):
        return RedirectResponse("/login", status_code=302)
    return None


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    redirect = _require_login(request)
    if redirect:
        return redirect

    probes = db.query(Probe).order_by(Probe.id.asc()).all()
    summary = {
        "total": len(probes),
        "up": sum(1 for p in probes if p.last_status == "up"),
        "down": sum(1 for p in probes if p.last_status == "down"),
        "unknown": sum(1 for p in probes if p.last_status == "unknown"),
    }
    recent_alerts = (
        db.query(Alert).order_by(Alert.id.desc()).limit(10).all()
    )
    names = {p.id: p.name for p in probes}

    # 健康率与占比，用于看板的环形图与分布条
    total = summary["total"]
    probed = summary["up"] + summary["down"]
    health_pct = round(summary["up"] * 100 / probed) if probed else 0
    if not total:
        health_color = "var(--text-faint)"
    elif summary["down"]:
        health_color = "var(--danger)"
    elif summary["unknown"]:
        health_color = "var(--warning)"
    else:
        health_color = "var(--success)"
    return render(
        request,
        "dashboard.html",
        probes=probes,
        summary=summary,
        recent_alerts=recent_alerts,
        probe_names=names,
        health_pct=health_pct,
        health_color=health_color,
        pct_up=round(summary["up"] * 100 / total) if total else 0,
        pct_down=round(summary["down"] * 100 / total) if total else 0,
        pct_unknown=round(summary["unknown"] * 100 / total) if total else 0,
    )


@router.get("/probes", response_class=HTMLResponse)
def probes_page(request: Request, db: Session = Depends(get_db)):
    redirect = _require_login(request)
    if redirect:
        return redirect
    probes = db.query(Probe).order_by(Probe.id.asc()).all()
    return render(request, "probes.html", probes=probes)


@router.get("/probes/new", response_class=HTMLResponse)
def probe_new_page(request: Request, db: Session = Depends(get_db)):
    redirect = _require_login(request)
    if redirect:
        return redirect
    return render(
        request,
        "probe_edit.html",
        probe=None,
        rules=[],
        recipients=_all_recipients(db),
        smtp_sources=_all_smtp_sources(db),
        selected_recipient_ids=[],
    )


@router.get("/probes/{probe_id}", response_class=HTMLResponse)
def probe_detail(request: Request, probe_id: int, db: Session = Depends(get_db)):
    redirect = _require_login(request)
    if redirect:
        return redirect
    probe = db.query(Probe).filter(Probe.id == probe_id).first()
    if probe is None:
        return RedirectResponse("/probes", status_code=302)
    rules = (
        db.query(ProbeRule)
        .filter(ProbeRule.probe_id == probe_id)
        .order_by(ProbeRule.sort_order.asc(), ProbeRule.id.asc())
        .all()
    )
    recipients = (
        db.query(Recipient)
        .join(ProbeRecipient, ProbeRecipient.recipient_id == Recipient.id)
        .filter(ProbeRecipient.probe_id == probe_id)
        .order_by(Recipient.id.asc())
        .all()
    )
    results = (
        db.query(ProbeResult)
        .filter(ProbeResult.probe_id == probe_id)
        .order_by(ProbeResult.id.desc())
        .limit(settings.result_keep_count)
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.probe_id == probe_id)
        .order_by(Alert.id.desc())
        .limit(20)
        .all()
    )
    return render(
        request,
        "probe_detail.html",
        probe=probe,
        rules=rules,
        recipients=recipients,
        all_recipients=_all_recipients(db),
        smtp_sources=_all_smtp_sources(db),
        results=results,
        alerts=alerts,
    )


@router.get("/probes/{probe_id}/edit", response_class=HTMLResponse)
def probe_edit_page(request: Request, probe_id: int, db: Session = Depends(get_db)):
    redirect = _require_login(request)
    if redirect:
        return redirect
    probe = db.query(Probe).filter(Probe.id == probe_id).first()
    if probe is None:
        return RedirectResponse("/probes", status_code=302)
    rules = (
        db.query(ProbeRule)
        .filter(ProbeRule.probe_id == probe_id)
        .order_by(ProbeRule.sort_order.asc())
        .all()
    )
    selected = [
        link.recipient_id for link in probe.recipient_links
    ]
    return render(
        request,
        "probe_edit.html",
        probe=probe,
        rules=rules,
        recipients=_all_recipients(db),
        smtp_sources=_all_smtp_sources(db),
        selected_recipient_ids=selected,
    )


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, db: Session = Depends(get_db)):
    redirect = _require_login(request)
    if redirect:
        return redirect
    alerts = db.query(Alert).order_by(Alert.id.desc()).limit(200).all()
    names = {p.id: p.name for p in db.query(Probe).all()}
    return render(request, "alerts.html", alerts=alerts, probe_names=names)


@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, db: Session = Depends(get_db)):
    redirect = _require_login(request)
    if redirect:
        return redirect
    allowlist = db.query(UrlAllowlist).order_by(UrlAllowlist.id.asc()).all()
    return render(
        request,
        "settings.html",
        smtp_sources=_all_smtp_sources(db),
        recipients=_all_recipients(db),
        allowlist=allowlist,
    )


def _all_recipients(db: Session):
    return db.query(Recipient).order_by(Recipient.id.asc()).all()


def _all_smtp_sources(db: Session):
    return db.query(SmtpSource).order_by(SmtpSource.id.asc()).all()
