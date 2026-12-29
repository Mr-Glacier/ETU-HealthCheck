# syntax=docker/dockerfile:1
# 接口健康检查系统 —— 生产镜像
#
# 构建：docker build -t etu-healthcheck .
# 运行：docker run -d --name healthcheck -p 8000:8000 \
#         -e APP_SECRET_KEY=... -e ADMIN_PASSWORD=... -e FERNET_KEY=... \
#         -v etu-data:/app/data etu-healthcheck

FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TZ=Asia/Shanghai \
    APP_HOST=0.0.0.0 \
    APP_PORT=8000 \
    APP_DATA_DIR=/app/data \
    APP_LOG_DIR=/app/logs

WORKDIR /app

# curl 用于容器健康检查
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# 先装依赖，利用镜像层缓存
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# 再拷代码，代码变更不会让依赖层失效
COPY . .

# 以非 root 用户运行
RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data /app/logs \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1

CMD ["python", "main.py"]
