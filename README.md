# 接口健康检查系统

多探针接口监控与邮件告警系统。定时探测配置的 HTTP 接口，按响应规则判定健康状态，异常时通过邮件通知相关人员。

技术栈：FastAPI + SQLAlchemy + APScheduler + SQLite + Jinja2

---

## 功能

### 探针管理
- 创建 / 编辑 / 启用 / 停用 / 删除探针
- 支持 GET、POST、PUT、PATCH、DELETE、HEAD、OPTIONS 方法
- 可配置请求头与请求体
- 每个探针可独立设置检查间隔、超时时间、失败阈值、告警冷却时间

### 响应规则
未配置规则时，仅以 HTTP 2xx 作为通过依据。规则可断言：

| 断言对象 | 说明 | 示例 |
| --- | --- | --- |
| `http_status` | HTTP 状态码 | 等于 200 |
| `json_path` | JSON 响应路径 | `$.code` 等于 0 |
| `response_time` | 响应耗时（毫秒） | 小于 500 |
| `body_contains` | 响应体包含文本 | 包含 `"status":"ok"` |
| `header` | 响应头 | `Content-Type` 包含 `application/json` |

支持的操作符：`eq` `ne` `gt` `gte` `lt` `lte` `contains` `not_contains` `exists` `not_exists` `regex` `in` `len_eq` `len_gte`

规则可组合为「全部满足」或「任一满足」，每条规则可设置级别（`critical` / `warning` / `info`）。

### 告警
- 连续失败达到阈值时自动发送告警邮件
- 探测恢复后自动发送恢复通知
- 冷却期内重复告警自动抑制
- 支持多个 SMTP 发信源，每个探针可指定使用哪一个
- 收件人库统一维护，配置探针时勾选通知人员
- 告警记录支持重发与确认

### 看板与记录
- 看板展示整体健康率、探针状态分布与最近告警
- 探针详情展示基本信息、规则清单与近期探测结果（时间、状态码、耗时、说明）
- 支持手动立即测试，实时查看规则命中情况
- 每个探针仅保留近期 6 条探测记录，历史数据自动清理

### 账号安全
- 用户可在设置页自助修改密码
- 修改成功后旧会话立即失效，需重新登录

---

## 使用

### 1. 安装

需要 Python 3.9 及以上。

```bash
cd d:\CODE\ETU_HealthCheck
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS
pip install -r requirements.txt
```

### 2. 配置

复制 `.env.example` 为 `.env` 并填写：

```ini
APP_SECRET_KEY=change-me-to-a-long-random-string
APP_HOST=127.0.0.1
APP_PORT=8000
APP_DEBUG=0

ADMIN_USERNAME=admin
ADMIN_PASSWORD=change-me

FERNET_KEY=
RESULT_KEEP_COUNT=6
```

`FERNET_KEY` 用于加密 SMTP 密码，生成方式：

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

> `FERNET_KEY` 设置后不可更换，否则已保存的 SMTP 密码将无法解密。

### 3. 启动

```bash
python main.py --init-admin    # 仅创建初始管理员账号
python main.py                 # 启动服务
```

访问地址：

| 地址 | 说明 |
| --- | --- |
| http://127.0.0.1:8000/ | 系统界面 |
| http://127.0.0.1:8000/docs | 接口文档 |
| http://127.0.0.1:8000/healthz | 健康检查 |

### 4. Docker 部署（可选）

```bash
docker build -t etu-healthcheck .

docker run -d --name healthcheck -p 8000:8000 \
  -e APP_SECRET_KEY=change-me-to-a-long-random-string \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD=change-me \
  -e FERNET_KEY=your-fernet-key \
  -v etu-data:/app/data \
  etu-healthcheck
```

`FERNET_KEY` 可用 `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` 生成。数据库保存在 `etu-data` 卷中，重建容器不会丢失数据。

### 5. 首次配置流程

1. 用 `ADMIN_USERNAME` / `ADMIN_PASSWORD` 登录。
2. 「设置 → SMTP 发信源」：新增发信源，用「测试邮件」确认可用。
3. 「设置 → 收件人库」：添加需要接收告警的人员。
4. 「设置 → SSRF 域名白名单」：添加需要被探测的域名，留空表示不限制。
5. 「探针 → 新建探针」：填写地址、勾选收件人、配置响应规则。
6. 回到「看板」查看整体健康度。

### 6. 日常使用

- **查看状态**：「看板」看整体健康度，「探针列表」看单个探针状态。
- **排查问题**：「探针详情 → 最近探测结果」查看状态码、耗时与失败原因；用「立即测试」查看规则逐条命中情况。
- **调整配置**：编辑探针可修改间隔、超时、阈值、冷却与规则；改完到「设置 → 调度状态」点「重载调度任务」立即生效。
- **处理告警**：「告警记录」中可查看失败原因、重发邮件或标记为已确认。
- **改密码**：「设置 → 修改密码」。

---

## 命令

```bash
python main.py                  # 启动服务
python main.py --init-admin     # 仅创建初始管理员
python -m pytest tests -q       # 运行单元测试
python scripts/smoke_test.py    # 本地冒烟验证
```
