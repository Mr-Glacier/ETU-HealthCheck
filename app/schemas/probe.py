# -*- coding: utf-8 -*-
"""请求/响应模型。

数值与布尔字段使用 Strict 类型：拒绝隐式转换（如 "5" -> 5），非法输入直接 422。
JSON 字符串字段使用 Any，保持调用方传入的原始 JSON 结构。
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

StrictStr = str


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# --------------------------------------------------------------------------
# 规则
# --------------------------------------------------------------------------
RuleOperator = Literal[
    "eq", "ne", "gt", "gte", "lt", "lte",
    "contains", "not_contains", "exists", "not_exists",
    "regex", "in", "len_eq", "len_gte",
]
RuleTarget = Literal[
    "http_status", "json_path", "response_time", "body_contains", "header"
]
RuleSeverity = Literal["critical", "warning", "info"]


class RuleCreate(StrictModel):
    target_type: RuleTarget
    operator: RuleOperator
    path: Optional[StrictStr] = Field(default=None, max_length=512)
    expected: Optional[Any] = None
    severity: RuleSeverity = "critical"
    enabled: StrictBool = True
    sort_order: StrictInt = 0


class RuleUpdate(StrictModel):
    target_type: Optional[RuleTarget] = None
    operator: Optional[RuleOperator] = None
    path: Optional[StrictStr] = Field(default=None, max_length=512)
    expected: Optional[Any] = None
    severity: Optional[RuleSeverity] = None
    enabled: Optional[StrictBool] = None
    sort_order: Optional[StrictInt] = None


class RuleOut(BaseModel):
    id: int
    probe_id: int
    target_type: str
    path: Optional[str]
    operator: str
    expected: Optional[Any]
    severity: str
    enabled: bool
    sort_order: int


class RuleTestRequest(StrictModel):
    sample_status: StrictInt = 200
    sample_body: Optional[Any] = None
    sample_headers: Dict[StrictStr, StrictStr] = Field(default_factory=dict)
    sample_latency_ms: StrictInt = 100


class RuleOutcomeOut(BaseModel):
    rule_id: Optional[int]
    target_type: str
    path: Optional[str]
    operator: str
    expected: Optional[Any]
    actual: Optional[Any]
    found: bool
    passed: bool
    severity: str
    message: str


class RuleTestResponse(BaseModel):
    matched: bool
    mode: str
    rules: List[RuleOutcomeOut]


# --------------------------------------------------------------------------
# 探针
# --------------------------------------------------------------------------
class ProbeCreate(StrictModel):
    name: StrictStr = Field(min_length=1, max_length=128)
    url: StrictStr = Field(min_length=1, max_length=2048)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = "GET"
    headers: Dict[StrictStr, StrictStr] = Field(default_factory=dict)
    body: Optional[Any] = None
    rule_mode: Literal["all", "any"] = "all"
    interval_seconds: StrictInt = Field(default=300, ge=10, le=86400)
    timeout_seconds: StrictInt = Field(default=15, ge=1, le=120)
    enabled: StrictBool = True
    fail_threshold: StrictInt = Field(default=3, ge=1, le=100)
    recovery_threshold: StrictInt = Field(default=1, ge=1, le=100)
    cooldown_minutes: StrictInt = Field(default=30, ge=0, le=1440)
    smtp_source_id: Optional[StrictInt] = None
    recipient_ids: List[StrictInt] = Field(default_factory=list)
    rules: List[RuleCreate] = Field(default_factory=list)


class ProbeUpdate(StrictModel):
    name: Optional[StrictStr] = Field(default=None, min_length=1, max_length=128)
    url: Optional[StrictStr] = Field(default=None, min_length=1, max_length=2048)
    method: Optional[Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]] = None
    headers: Optional[Dict[StrictStr, StrictStr]] = None
    body: Optional[Any] = None
    rule_mode: Optional[Literal["all", "any"]] = None
    interval_seconds: Optional[StrictInt] = Field(default=None, ge=10, le=86400)
    timeout_seconds: Optional[StrictInt] = Field(default=None, ge=1, le=120)
    enabled: Optional[StrictBool] = None
    fail_threshold: Optional[StrictInt] = Field(default=None, ge=1, le=100)
    recovery_threshold: Optional[StrictInt] = Field(default=None, ge=1, le=100)
    cooldown_minutes: Optional[StrictInt] = Field(default=None, ge=0, le=1440)
    smtp_source_id: Optional[StrictInt] = None
    recipient_ids: Optional[List[StrictInt]] = None
    rules: Optional[List[RuleCreate]] = None


class ProbeOut(BaseModel):
    id: int
    name: str
    url: str
    method: str
    headers: Dict[str, str]
    body: Optional[Any]
    rule_mode: str
    interval_seconds: int
    timeout_seconds: int
    enabled: bool
    fail_threshold: int
    recovery_threshold: int
    cooldown_minutes: int
    smtp_source_id: Optional[int]
    smtp_source_name: Optional[str] = None
    recipient_ids: List[int] = []
    recipient_emails: List[str] = []
    last_status: str
    last_error: Optional[str]
    fail_count: int
    created_at: str
    updated_at: str


class ProbeListOut(BaseModel):
    items: List[ProbeOut]
    page: int
    size: int
    total: int


# --------------------------------------------------------------------------
# 结果 / 告警
# --------------------------------------------------------------------------
class ResultOut(BaseModel):
    id: int
    probe_id: int
    ok: bool
    http_status: Optional[int]
    latency_ms: Optional[int]
    failed_rule_id: Optional[int]
    message: Optional[str]
    response_snippet: Optional[str]
    created_at: str


class ResultListOut(BaseModel):
    items: List[ResultOut]
    total: int


class AlertOut(BaseModel):
    id: int
    probe_id: int
    probe_name: Optional[str] = None
    level: str
    status: str
    message: str
    recipients: str
    mail_error: Optional[str]
    created_at: str


class AlertListOut(BaseModel):
    items: List[AlertOut]
    page: int
    size: int
    total: int


# --------------------------------------------------------------------------
# 收件人库
# --------------------------------------------------------------------------
class RecipientCreate(StrictModel):
    email: StrictStr = Field(min_length=3, max_length=254)
    name: StrictStr = Field(default="", max_length=128)
    enabled: StrictBool = True


class RecipientUpdate(StrictModel):
    email: Optional[StrictStr] = Field(default=None, min_length=3, max_length=254)
    name: Optional[StrictStr] = Field(default=None, max_length=128)
    enabled: Optional[StrictBool] = None


class RecipientOut(BaseModel):
    id: int
    name: str
    email: str
    enabled: bool
    created_at: str


# --------------------------------------------------------------------------
# 设置
# --------------------------------------------------------------------------
class SmtpSourceIn(StrictModel):
    name: StrictStr = Field(min_length=1, max_length=128)
    host: StrictStr = Field(min_length=1, max_length=255)
    port: StrictInt = Field(default=465, ge=1, le=65535)
    username: StrictStr = Field(min_length=1, max_length=255)
    password: Optional[StrictStr] = Field(default=None, max_length=512)
    use_ssl: StrictBool = True
    from_addr: StrictStr = Field(min_length=1, max_length=255)
    enabled: StrictBool = True


class SmtpSourceUpdate(StrictModel):
    name: Optional[StrictStr] = Field(default=None, min_length=1, max_length=128)
    host: Optional[StrictStr] = Field(default=None, min_length=1, max_length=255)
    port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    username: Optional[StrictStr] = Field(default=None, min_length=1, max_length=255)
    password: Optional[StrictStr] = Field(default=None, max_length=512)
    use_ssl: Optional[StrictBool] = None
    from_addr: Optional[StrictStr] = Field(default=None, min_length=1, max_length=255)
    enabled: Optional[StrictBool] = None


class SmtpSourceOut(BaseModel):
    id: int
    name: str
    host: str
    port: int
    username: str
    password: str = "********"
    use_ssl: bool
    from_addr: str
    enabled: bool
    has_password: bool = True
    updated_at: Optional[str] = None


class AllowlistIn(StrictModel):
    pattern: StrictStr = Field(min_length=1, max_length=255)


class AllowlistOut(BaseModel):
    id: int
    pattern: str
    enabled: bool


class LoginRequest(StrictModel):
    username: StrictStr = Field(min_length=1, max_length=64)
    password: StrictStr = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    username: str
    authenticated: bool


class PasswordChangeRequest(StrictModel):
    old_password: StrictStr = Field(min_length=1, max_length=256)
    new_password: StrictStr = Field(min_length=8, max_length=256)
    confirm_password: StrictStr = Field(min_length=8, max_length=256)


class ProbeTestResponse(BaseModel):
    ok: bool
    http_status: Optional[int] = None
    latency_ms: Optional[int] = None
    matched: bool
    message: str
    rules: List[RuleOutcomeOut]
    response_snippet: Optional[str] = None
