# 接口健康检查系统 · 操作手册

多探针接口监控与邮件告警系统。定时探测配置的 HTTP 接口，按响应规则判定健康状态，异常时通过邮件通知相关人员。

- 后端：FastAPI + SQLAlchemy + APScheduler + SQLite
- 前端：服务端渲染（Jinja2）+ 原生 JS
- 端口默认 `8000`，数据默认存放在 `data/healthcheck.db`

---

## 一、快速开始

### 1. 环境准备

需要 Python 3.9 及以上。

```bash
cd d:\CODE\ETU_HealthCheck
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS
pip install -r requirements.txt
```

### 2. 配置环境变量

复制 [.env.example](file:///d:/CODE/ETU_HealthCheck/.env.example) 为 `.env` 并按需修改：

```ini
APP_SECRET_KEY=change-me-to-a-long-random-string
APP_HOST=127.0.0.1
APP_PORT=8000
APP_DEBUG=0

ADMIN_USERNAME=admin
ADMIN_PASSWORD=change-me

FERNET_KEY=            # 用于加密 SMTP 密码，必须填写
RESULT_KEEP_COUNT=6    # 每个探针保留的近期探测记录条数
```

`FERNET_KEY` 生成方式：

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

> `FERNET_KEY` 一旦设置就不能更换，否则已保存的 SMTP 密码将无法解密。

### 3. 初始化并启动

```bash
python main.py --init-admin    # 仅创建初始管理员账号
python main.py                 # 启动 Web 服务
```

启动后访问：

| 地址 | 说明 |
| --- | --- |
| http://127.0.0.1:8000/ | 系统界面 |
| http://127.0.0.1:8000/docs | Swagger 接口文档 |
| http://127.0.0.1:8000/healthz | 健康检查接口 |

### 4. 首次使用顺序

1. 登录（使用 `ADMIN_USERNAME` / `ADMIN_PASSWORD`）。
2. 进入「设置 → SMTP 发信源」，新增发信源并发送测试邮件确认可用。
3. 进入「设置 → 收件人库」，添加接收告警通知的人员。
4. 进入「设置 → SSRF 域名白名单」，添加需要被探测的域名（留空表示不限制域名）。
5. 进入「探针 → 新建探针」，配置监控目标、收件人与响应规则。
6. 回到「看板」查看整体健康度。

---

## 二、功能操作说明

### 2.1 看板（`/`）

展示所有探针的健康总览：

- **整体健康度环形图**：正常探针数 ÷ 已被探测探针数；有异常时整体显示红色，未探测过显示黄色。
- **统计卡片**：探针总数、正常、异常、未探测。
- **探针状态表**：每个探针的最近状态、连续失败次数、最近错误信息。
- **最近告警**：最新 10 条告警记录，点击可跳转到对应探针。

### 2.2 探针管理（`/probes`）

列表展示全部探针，可执行**详情 / 编辑 / 启用停用 / 删除**操作。

#### 新建 / 编辑探针

| 配置项 | 说明 | 取值范围 |
| --- | --- | --- |
| 名称 | 探针唯一标识，重名保存会报错 | 最长 128 字符 |
| 方法 | 请求方法 | GET / POST / PUT / PATCH / DELETE / HEAD / OPTIONS |
| URL | 被探测地址，仅支持 http/https | 最长 2048 字符 |
| 请求头 | JSON 对象，敏感头与内网头不允许自定义 | 如 `{"Accept":"application/json"}` |
| 请求体 | JSON，可为空 | 任意 JSON |
| 规则组合 | 多条规则的组合方式 | `all` 全部满足 / `any` 任一满足 |
| 检查间隔 | 自动探测周期（秒） | 10 ~ 86400 |
| 超时 | 单次请求超时（秒） | 1 ~ 120 |
| 失败阈值 | 连续失败多少次后发告警 | 1 ~ 100 |
| 告警冷却 | 同一探针两次告警的最小间隔（分钟） | 0 ~ 1440 |
| 启用该探针 | 关闭后不再自动探测 | 勾选 / 不勾选 |

#### 告警发送配置

- **SMTP 源**：选择探针使用哪个发信源；不选则使用第一个启用的源。
- **收件人**：从收件人库中勾选需要通知的人（可多选）。收件人库中停用的人员不会被通知。

#### 响应规则

未配置任何规则时，仅以 **HTTP 2xx** 作为通过依据。

规则字段说明：

| 字段 | 说明 |
| --- | --- |
| 断言对象 | `http_status` 状态码 / `json_path` JSON 路径 / `response_time` 响应耗时(ms) / `body_contains` 响应体包含 / `header` 响应头 |
| 操作符 | `eq` `ne` `gt` `gte` `lt` `lte` `contains` `not_contains` `exists` `not_exists` `regex` `in` `len_eq` `len_gte` |
| 路径 | `json_path` 与 `header` 类型必填。JSON 路径如 `$.code`；响应头如 `Content-Type` |
| 期望值 | 支持 JSON 字面量（`200`、`true`、`null`、数组、对象），否则按字符串处理 |
| 级别 | `critical` / `warning` / `info`，用于告警邮件标题与告警记录标识 |

规则示例：

| 断言对象 | 操作符 | 路径 | 期望值 | 含义 |
| --- | --- | --- | --- | --- |
| http_status | eq | - | 200 | 状态码必须为 200 |
| json_path | eq | `$.code` | 0 | 业务返回码必须为 0 |
| json_path | exists | `$.data.token` | - | 响应中必须存在该字段 |
| response_time | lt | - | 500 | 响应耗时小于 500ms |
| body_contains | contains | - | `"status":"ok"` | 响应体包含指定文本 |
| header | contains | `Content-Type` | `application/json` | 响应头包含指定内容 |

规则保存后可在探针详情页「响应规则」中查看和删除，也可用「立即测试」按钮对当前目标实际发起一次探测（不会写入记录）。

### 2.3 探针详情（`/probes/{id}`）

- **基本信息**：地址、规则组合、间隔、超时、阈值、冷却、SMTP 源、连续失败次数、最近错误。
- **告警收件人**：当前探针勾选的通知人员。
- **响应规则**：规则清单，可快速删除单条规则。
- **最近探测结果**：仅保留近期 6 条（由 `RESULT_KEEP_COUNT` 控制），显示时间、结果、状态码、耗时与说明。
- **立即测试**：手动探测一次，返回本次的 HTTP 状态码、耗时与逐条规则命中情况。

### 2.4 告警记录（`/alerts`）

展示最近 200 条告警，包含级别、状态、收件人与失败原因。

| 状态 | 含义 |
| --- | --- |
| `pending` | 待发送 |
| `sent` | 已发送成功 |
| `failed` | 发送失败（错误信息见「错误」列） |
| `suppressed` | 已抑制（处于冷却期，或未配置收件人） |

可用操作：

- **重发**：用该探针绑定的 SMTP 源重新发送这封告警邮件。
- **确认**：将记录标记为已抑制，避免重复处理。

告警级别 `recovery` 表示恢复通知：探针在发出告警后探测再次成功时自动发出。

### 2.5 系统设置（`/settings`）

#### SMTP 发信源

可配置多个发信源，探针在配置时选择使用哪一个。

| 字段 | 说明 |
| --- | --- |
| 名称 | 发信源唯一名称 |
| 主机 / 端口 | SMTP 服务器地址，SSL 通常为 465 |
| 账号 / 密码 | 登录凭据，密码使用 Fernet 加密存储，编辑时留空表示不修改 |
| 发件人 | 邮件 From 地址 |
| 使用 SSL | 勾选使用 SSL/TLS（465）；不勾选使用 STARTTLS（587） |
| 启用该源 | 停用后不参与发送，但保留配置 |

「测试邮件」区块可向任意地址发送一封测试邮件，用于验证配置是否正确。

#### 收件人库

维护需要接收告警的人员名单（姓名可选，邮箱必填）。停用的人员仍保留在库中，但不会收到通知。

#### SSRF 域名白名单

限制探针可以探测的域名。

- 留空表示不限制域名（但仍会阻断内网与保留地址）。
- 支持通配：`*.example.com` 匹配所有子域。
- 填写完整域名时仅精确匹配（如 `api.example.com`）。

#### 修改密码

输入原密码与两次新密码（至少 8 位）即可修改当前登录账号的密码。新密码需与确认密码一致，且不能与原密码相同。**修改成功后当前会话立即失效，需要重新登录。**

#### 调度状态

展示 APScheduler 中已注册的定时任务。修改探针的检查间隔或启用状态后，可点击「重载调度任务」立即应用。

---

## 三、告警与恢复流程

1. 探测执行 → 规则求值 → 判定通过 / 失败。
2. 失败时 `fail_count` 累加，看板状态变为 `down`。
3. `fail_count` 达到「失败阈值」时生成告警记录并发送邮件；发送成功后 `fail_count` 归零。
4. 处于「告警冷却」期内的重复告警会被标记为 `suppressed`，不再发信。
5. 探测再次成功时发出「恢复通知」，并将状态置回 `up`。

---

## 四、安全机制

| 机制 | 说明 |
| --- | --- |
| 密码哈希 | 使用 Argon2 存储密码哈希，不落明文 |
| 会话鉴权 | 所有页面与接口均需登录，会话基于签名 Cookie |
| CSRF | 所有写操作校验 `X-CSRF-Token`，登录表单同样校验 |
| SSRF 防护 | 仅允许 http/https；阻断内网、回环、链路本地与云元数据地址；解析后二次校验防止 DNS rebinding |
| 头注入防护 | 请求头名称与值做字符白名单校验，禁止自定义敏感头 |
| 凭据加密 | SMTP 密码用 Fernet 加密存储，接口返回一律脱敏为 `********` |
| SQL 注入防护 | 全部查询使用参数化表达式，排序字段走白名单，不提供自定义 SQL 接口 |
| 登录限流 | 同一用户名 + IP 连续失败达到阈值后临时锁定 |
| 响应头 | 统一添加 CSP、X-Content-Type-Options、X-Frame-Options、Referrer-Policy |
| XSS 防护 | 模板自动转义，前端动态内容用 DOM API 写入而非拼接 HTML |
| 审计日志 | 关键写操作（探针、规则、收件人、SMTP 源、密码修改等）记录到 `audit_logs` 表 |

---

## 五、数据保留策略

- **探测记录**：每个探针仅保留近期 `RESULT_KEEP_COUNT` 条（默认 6）。写入新记录时自动删除更早的记录，服务启动时也会清理历史遗留数据。需要更长历史时调大该配置即可。
- **告警记录**：暂不自动清理，可按需在数据库中处理。
- **审计日志**：保留天数由 `audit_retention_days` 配置项描述（当前未启用自动清理任务）。

---

## 六、配置项一览

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `APP_SECRET_KEY` | `dev-insecure-secret` | 会话签名密钥，生产环境必须设置 |
| `APP_HOST` | `127.0.0.1` | 监听地址 |
| `APP_PORT` | `8000` | 监听端口 |
| `APP_DEBUG` | `0` | 调试模式，开启后关闭 Host 校验并输出 DEBUG 日志 |
| `APP_DATA_DIR` | `./data` | 数据目录 |
| `APP_LOG_DIR` | `./logs` | 日志目录 |
| `DATABASE_URL` | `sqlite:///data/healthcheck.db` | 数据库连接串 |
| `ADMIN_USERNAME` | `admin` | 初始管理员用户名 |
| `ADMIN_PASSWORD` | 空 | 初始管理员密码，仅在用户表为空时使用 |
| `FERNET_KEY` | 空 | 凭据加密密钥，必须配置 |
| `RESULT_KEEP_COUNT` | `6` | 每个探针保留的探测记录条数 |
| `ALLOWED_HOSTS` | 空 | 允许的 Host 列表，逗号分隔 |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | 空 | SMTP 兜底配置，数据库中已有发信源时以数据库为准 |

---

## 七、常用命令

```bash
# 启动服务
python main.py

# 仅创建初始管理员
python main.py --init-admin

# 运行单元测试
python -m pytest tests -q

# 本地冒烟验证（覆盖鉴权、CSRF、SSRF、注入防护、页面渲染等）
python scripts/smoke_test.py
```

---

## 八、常见问题

**Q：页面上看不到任何探针数据 / 提示未登录？**
会话 Cookie 有效期为 8 小时（`session_max_age`），超时后需重新登录。若未配置 `APP_SECRET_KEY`，服务重启会生成临时密钥，登录态同样失效。

**Q：探针一直显示「未探测」？**
说明 APScheduler 未启动或该探针处于停用状态。检查终端日志中是否有「未安装 apscheduler」提示，并确认探针已勾选「启用该探针」，随后到「设置 → 调度状态」点击「重载调度任务」。

**Q：创建探针报「域名不在白名单内」？**
把目标域名添加到「设置 → SSRF 域名白名单」，或留空白名单以允许全部域名。

**Q：创建探针报「目标地址指向内网或保留网段，已阻止」？**
系统禁止探测内网、回环、链路本地与云元数据地址，这是 SSRF 防护策略，不可关闭。

**Q：告警邮件发不出去？**
在「设置 → 测试邮件」发送测试邮件，根据返回的错误信息排查：SMTP 服务器地址与端口、SSL 与 STARTTLS 选项是否匹配、账号密码是否正确、是否需要授权码而非登录密码。

**Q：告警邮件没收到，但告警记录显示 sent？**
检查是否处于「告警冷却」期（此时记录为 `suppressed`），以及收件人是否在收件人库中被停用。

**Q：修改密码后需要重新登录？**
是的，这是安全设计，修改成功后旧会话立即清除。

**Q：数据库文件在哪里？怎么备份？**
默认在 `data/healthcheck.db`（SQLite 开启了 WAL 模式，备份时需同时复制 `.db`、`-wal`、`-shm` 三个文件，或先停止服务再复制）。

---

## 九、目录结构

```
ETU_HealthCheck/
├── main.py                  启动入口（支持 --init-admin）
├── requirements.txt
├── .env.example             配置模板
├── app/
│   ├── main.py              FastAPI 应用装配、生命周期
│   ├── core/                配置、数据库、依赖、错误处理、迁移、安全工具
│   ├── models/              数据模型（探针、告警、设置）
│   ├── schemas/             请求/响应模型
│   ├── routers/             api.py（JSON 接口）、pages.py（页面）
│   ├── services/            探测器、规则引擎、告警、邮件、调度
│   ├── templates/           Jinja2 模板
│   └── static/              CSS / JS
├── data/                    SQLite 数据库
├── logs/                    运行日志
├── scripts/smoke_test.py    冒烟验证脚本
└── tests/                   pytest 测试
```
