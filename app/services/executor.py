# -*- coding: utf-8 -*-
"""探针执行器：发起 HTTP 请求并按规则判定结果。"""

import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.services.rule_engine import EvaluationResult, RuleSpec, evaluate_rules

RESPONSE_SNIPPET_LIMIT = 2048


@dataclass
class ProbeExecution:
    ok: bool
    http_status: Optional[int] = None
    latency_ms: Optional[int] = None
    matched: bool = False
    message: str = ""
    response_snippet: Optional[str] = None
    body_json: Optional[Any] = None
    evaluation: Optional[EvaluationResult] = None
    error: Optional[str] = None


def _decode_body(content: bytes, content_type: str) -> Tuple[str, Any]:
    """返回 (文本, 解析后的 JSON 或 None)。"""
    charset = "utf-8"
    if "charset=" in (content_type or "").lower():
        charset = content_type.lower().split("charset=")[-1].split(";")[0].strip() or "utf-8"
    try:
        text = content.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        text = content.decode("utf-8", errors="replace")

    parsed = None
    if "json" in (content_type or "").lower():
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = None
    return text, parsed


def execute_probe(
    url: str,
    method: str,
    headers: dict,
    body: Optional[Any],
    timeout_seconds: int,
    rule_specs: List[RuleSpec],
    rule_mode: str,
    client: Optional[httpx.Client] = None,
) -> ProbeExecution:
    """执行一次探测。不抛异常，失败信息通过返回值携带。"""
    request_body = None
    if body is not None:
        if isinstance(body, (dict, list)):
            request_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            request_body = body.encode("utf-8")
        else:
            request_body = str(body).encode("utf-8")

    owns_client = client is None
    if owns_client:
        client = httpx.Client(
            follow_redirects=False,  # 防重定向绕过 SSRF 校验
            timeout=httpx.Timeout(timeout_seconds, connect=min(timeout_seconds, 10)),
            verify=True,
        )

    started = time.perf_counter()
    try:
        response = client.request(
            method.upper(),
            url,
            headers=headers or None,
            content=request_body,
        )
        latency_ms = int((time.perf_counter() - started) * 1000)
        content_type = response.headers.get("content-type", "")
        text, parsed = _decode_body(response.content, content_type)

        context = {
            "status_code": response.status_code,
            "latency_ms": latency_ms,
            "headers": dict(response.headers),
            "body_text": text,
            "body_json": parsed,
        }
        evaluation = evaluate_rules(rule_specs, rule_mode, context)

        # HTTP 层错误直接判定失败（除非规则显式要求非 2xx）
        status_ok = 200 <= response.status_code < 300
        if not status_ok and evaluation.matched:
            # 规则通过但状态码非 2xx：仅当规则显式断言状态码时才认为通过
            has_status_rule = any(s.target_type == "http_status" for s in rule_specs)
            if not has_status_rule:
                evaluation.matched = False
                evaluation.failed_rule_id = None
                evaluation.message = f"HTTP {response.status_code}"

        return ProbeExecution(
            ok=evaluation.matched,
            http_status=response.status_code,
            latency_ms=latency_ms,
            matched=evaluation.matched,
            message=evaluation.message,
            response_snippet=text[:RESPONSE_SNIPPET_LIMIT],
            body_json=parsed,
            evaluation=evaluation,
        )
    except httpx.TimeoutException:
        return ProbeExecution(
            ok=False,
            latency_ms=int((time.perf_counter() - started) * 1000),
            message=f"请求超时（>{timeout_seconds}s）",
            error="timeout",
        )
    except httpx.TooManyRedirects:
        return ProbeExecution(ok=False, message="重定向次数过多", error="redirect")
    except httpx.HTTPError as exc:
        return ProbeExecution(
            ok=False,
            message=f"请求失败: {type(exc).__name__}",
            error=type(exc).__name__,
        )
    except Exception as exc:  # 兜底，探测器不应因单次异常中断调度
        return ProbeExecution(
            ok=False,
            message=f"未知异常: {type(exc).__name__}",
            error=type(exc).__name__,
        )
    finally:
        if owns_client and client is not None:
            client.close()
