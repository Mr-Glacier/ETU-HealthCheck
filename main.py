#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""接口健康检查系统 - 启动入口。

用法：
    python main.py                # 启动 Web 服务（含调度器）
    python main.py --init-admin   # 仅创建初始管理员账号
"""

import argparse
import logging
import sys

from app.core.config import settings

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("healthcheck")


def main() -> int:
    parser = argparse.ArgumentParser(description="接口健康检查系统")
    parser.add_argument(
        "--init-admin", action="store_true", help="仅创建初始管理员账号后退出"
    )
    args = parser.parse_args()

    from app.core.db import init_db
    from app.main import app, ensure_admin

    init_db()

    if args.init_admin:
        ensure_admin()
        logger.info("管理员账号初始化完成")
        return 0

    import uvicorn

    logger.info("服务启动中: http://%s:%s", settings.host, settings.port)
    logger.info("接口文档: http://%s:%s/docs", settings.host, settings.port)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level="debug" if settings.debug else "info",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
