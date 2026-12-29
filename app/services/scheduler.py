# -*- coding: utf-8 -*-
"""APScheduler 调度：注册/注销探针任务，周期性清理历史数据。

APScheduler 为延迟导入：未安装时应用仍可正常提供 API 与页面，
只是不会自动执行探测，便于在开发机上演示。
"""

import logging
from typing import Any, Dict, List, Optional

from app.core.db import SessionLocal
from app.models.probe import Probe

logger = logging.getLogger("healthcheck.scheduler")

_scheduler = None
_aps_available = True

JOB_PREFIX = "probe:"


def _require_scheduler():
    global _scheduler, _aps_available
    if _scheduler is None:
        from apscheduler.schedulers.background import BackgroundScheduler

        _scheduler = BackgroundScheduler(
            timezone="Asia/Shanghai",
            job_defaults={"coalesce": True, "max_instances": 1},
        )
    return _scheduler


def init_scheduler() -> bool:
    """启动调度器并注册全部启用中的探针。返回是否启动成功。"""
    global _aps_available
    try:
        scheduler = _require_scheduler()
    except ImportError:
        _aps_available = False
        logger.warning("未安装 apscheduler，自动探测调度未启用")
        return False

    if not scheduler.running:
        scheduler.start()
    reload_all()
    return True


def shutdown_scheduler() -> None:
    global _scheduler
    if _scheduler is not None and _scheduler.running:
        _scheduler.shutdown(wait=False)


def list_jobs() -> List[Dict[str, Any]]:
    if _scheduler is None:
        return []
    return [
        {
            "id": job.id,
            "next_run_time": job.next_run_time.isoformat() if job.next_run_time else None,
        }
        for job in _scheduler.get_jobs()
    ]


def _job_key(probe_id: int) -> str:
    return f"{JOB_PREFIX}{probe_id}"


def run_probe_job(probe_id: int) -> None:
    """单个探针的探测任务。异常必须被吞掉，否则会影响后续调度。"""
    from app.services.alerts import handle_probe_failure, handle_probe_recovery
    from app.services.probes import record_result, run_probe

    db = SessionLocal()
    try:
        probe = db.query(Probe).filter(Probe.id == probe_id).first()
        if probe is None or not probe.enabled:
            return

        execution = run_probe(db, probe)
        record_result(db, probe, execution)

        if execution.ok:
            handle_probe_recovery(db, probe)
        else:
            handle_probe_failure(db, probe, execution)

        db.commit()
    except Exception:
        db.rollback()
        logger.exception("探针 %s 执行失败", probe_id)
    finally:
        db.close()


def register_probe(probe_id: int, interval_seconds: int) -> bool:
    """注册（或更新）单个探针的定时任务。"""
    if not _aps_available:
        return False
    try:
        scheduler = _require_scheduler()
        key = _job_key(probe_id)
        if scheduler.get_job(key) is not None:
            scheduler.remove_job(key)
        scheduler.add_job(
            run_probe_job,
            "interval",
            seconds=max(10, int(interval_seconds)),
            id=key,
            args=[probe_id],
            replace_existing=True,
        )
        return True
    except Exception:
        logger.exception("注册探针 %s 调度任务失败", probe_id)
        return False


def unregister_probe(probe_id: int) -> bool:
    if _scheduler is None:
        return False
    try:
        key = _job_key(probe_id)
        if _scheduler.get_job(key) is not None:
            _scheduler.remove_job(key)
            return True
    except Exception:
        logger.exception("注销探针 %s 调度任务失败", probe_id)
    return False


def reload_all() -> int:
    """按数据库中的探针重建全部调度任务。"""
    if not _aps_available:
        return 0
    db = SessionLocal()
    try:
        probes = db.query(Probe).filter(Probe.enabled.is_(True)).all()
        active_ids = set()
        for probe in probes:
            active_ids.add(probe.id)
            register_probe(probe.id, probe.interval_seconds)

        # 清理已停用或已删除探针的残留任务
        if _scheduler is not None:
            for job in _scheduler.get_jobs():
                if not job.id.startswith(JOB_PREFIX):
                    continue
                try:
                    pid = int(job.id[len(JOB_PREFIX):])
                except ValueError:
                    continue
                if pid not in active_ids:
                    _scheduler.remove_job(job.id)
        return len(active_ids)
    finally:
        db.close()
