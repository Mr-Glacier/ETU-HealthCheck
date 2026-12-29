# -*- coding: utf-8 -*-
"""响应规则引擎：把 HTTP 响应按结构化规则判定为通过/失败。

安全约束（核心设计）：
- 规则以结构化数据表达，**不做任何表达式求值**，全链路无 eval/exec。
- JSON 路径解析器是自研的受限子集实现，只支持 `$.a.b[0].c`，无法构造任意代码。
- 正则操作符限制 pattern 长度并预编译，避免 ReDoS。
- 所有比较都是类型安全的显式分支，不依赖 Python 隐式转换。
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

MAX_REGEX_LENGTH = 200
MAX_JSON_PATH_LENGTH = 512
MAX_EXPECTED_LENGTH = 4096


class RuleError(Exception):
    """规则定义或求值错误。"""


# --------------------------------------------------------------------------
# 受限 JSON 路径解析
# --------------------------------------------------------------------------
_PATH_TOKEN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_\-]*)|\[(\d+)\]$")


def parse_json_path(path: str) -> List[Tuple[str, Any]]:
    """把 `$.data.items[0].status` 解析成 token 列表。

    支持的语法子集：
    - `$` 根节点
    - `.name` 对象键（键名限 ASCII 字母数字下划线连字符）
    - `[0]` 数组下标（仅非负整数）

    不支持通配符、过滤器、脚本表达式——这是刻意的取舍，
    使路径不可能被用来执行代码。
    """
    if not path or len(path) > MAX_JSON_PATH_LENGTH:
        raise RuleError("JSON 路径为空或过长")
    path = path.strip()
    if not path.startswith("$"):
        raise RuleError("JSON 路径必须以 $ 开头")

    tokens = []
    rest = path[1:]
    while rest:
        if rest.startswith("."):
            rest = rest[1:]
            match = re.match(r"^[A-Za-z_][A-Za-z0-9_\-]*", rest)
            if not match:
                raise RuleError(f"非法的 JSON 路径片段: {path}")
            tokens.append(("key", match.group(0)))
            rest = rest[match.end():]
        elif rest.startswith("["):
            end = rest.find("]")
            if end == -1:
                raise RuleError(f"非法的 JSON 路径片段: {path}")
            index_text = rest[1:end]
            if not index_text.isdigit():
                raise RuleError(f"数组下标必须为非负整数: {path}")
            tokens.append(("index", int(index_text)))
            rest = rest[end + 1:]
        else:
            raise RuleError(f"非法的 JSON 路径片段: {path}")
    return tokens


def extract_by_path(data: Any, path: str) -> Tuple[bool, Any]:
    """按路径取值。返回 (是否找到, 实际值)。"""
    tokens = parse_json_path(path)
    current = data
    for kind, token in tokens:
        if kind == "key":
            if not isinstance(current, dict) or token not in current:
                return False, None
            current = current[token]
        else:
            if not isinstance(current, list) or token >= len(current):
                return False, None
            current = current[token]
    return True, current


# --------------------------------------------------------------------------
# 比较操作符
# --------------------------------------------------------------------------
def _as_number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _comparable(actual: Any, expected: Any) -> bool:
    """仅当两侧都是数值时允许大小比较，避免 '10' < '9' 这类字符串比较陷阱。"""
    a = _as_number(actual)
    b = _as_number(expected)
    return a is not None and b is not None


def _as_number_loose(value: Any) -> Optional[float]:
    """宽松数值解析：数字或纯数字字符串。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _values_equal(actual: Any, expected: Any) -> bool:
    """相等判定。

    - 两侧均可视为数值时按数值比较（避免 "200" != 200 的类型陷阱）
    - 两侧均为字符串时按字符串比较
    - 其余情况使用 Python 相等语义
    """
    a = _as_number_loose(actual)
    b = _as_number_loose(expected)
    if a is not None and b is not None:
        return a == b
    if isinstance(actual, str) and isinstance(expected, str):
        return actual == expected
    if actual is None or expected is None:
        return actual is None and expected is None
    return actual == expected


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _as_collection(value: Any) -> List[Any]:
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, str):
        return [value]
    return [value]


def apply_operator(operator: str, actual: Any, expected: Any) -> bool:
    """执行单个操作符比较。返回是否通过。"""
    if operator == "eq":
        return _values_equal(actual, expected)
    if operator == "ne":
        return not _values_equal(actual, expected)
    if operator == "gt":
        return _comparable(actual, expected) and actual > expected
    if operator == "gte":
        return _comparable(actual, expected) and actual >= expected
    if operator == "lt":
        return _comparable(actual, expected) and actual < expected
    if operator == "lte":
        return _comparable(actual, expected) and actual <= expected
    if operator == "contains":
        return _to_text(expected) in _to_text(actual)
    if operator == "not_contains":
        return _to_text(expected) not in _to_text(actual)
    if operator == "exists":
        return actual is not None
    if operator == "not_exists":
        return actual is None
    if operator == "regex":
        pattern = _to_text(expected)
        if len(pattern) > MAX_REGEX_LENGTH:
            raise RuleError("正则表达式过长")
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            raise RuleError(f"正则表达式非法: {exc}") from exc
        return compiled.search(_to_text(actual)) is not None
    if operator == "in":
        return actual in _as_collection(expected)
    if operator == "len_eq":
        return len(_to_text(actual)) == expected
    if operator == "len_gte":
        return len(_to_text(actual)) >= expected
    raise RuleError(f"不支持的操作符: {operator}")


# --------------------------------------------------------------------------
# 规则求值
# --------------------------------------------------------------------------
@dataclass
class RuleSpec:
    """一条待求值的规则（与数据库模型解耦，便于单测）。"""

    id: Optional[int]
    target_type: str
    operator: str
    path: Optional[str] = None
    expected: Any = None
    severity: str = "critical"


@dataclass
class RuleOutcome:
    rule_id: Optional[int]
    target_type: str
    path: Optional[str]
    operator: str
    expected: Any
    actual: Any
    found: bool
    passed: bool
    severity: str
    message: str


@dataclass
class EvaluationResult:
    matched: bool
    mode: str
    outcomes: List[RuleOutcome] = field(default_factory=list)
    failed_rule_id: Optional[int] = None
    message: str = ""


def _read_target(spec: RuleSpec, context: Dict[str, Any]) -> Tuple[bool, Any]:
    """按 target_type 取出待比较的实际值。返回 (是否找到, 值)。"""
    if spec.target_type == "http_status":
        return True, context.get("status_code")

    if spec.target_type == "response_time":
        return True, context.get("latency_ms")

    if spec.target_type == "body_contains":
        return True, context.get("body_text")

    if spec.target_type == "header":
        if not spec.path:
            raise RuleError("header 类型规则必须指定 path")
        headers = context.get("headers") or {}
        lowered = {str(k).lower(): v for k, v in headers.items()}
        key = spec.path.strip().lower()
        if key not in lowered:
            return False, None
        return True, lowered[key]

    if spec.target_type == "json_path":
        if not spec.path:
            raise RuleError("json_path 类型规则必须指定 path")
        body = context.get("body_json")
        if body is None:
            return False, None
        return extract_by_path(body, spec.path)

    raise RuleError(f"不支持的断言对象: {spec.target_type}")


def _describe(expected: Any) -> str:
    return _to_text(expected)


def evaluate_rule(spec: RuleSpec, context: dict) -> RuleOutcome:
    found, actual = _read_target(spec, context)
    expected = spec.expected

    if spec.operator == "exists":
        passed = found and actual is not None
    elif spec.operator == "not_exists":
        passed = not found or actual is None
    else:
        if not found:
            passed = False
        else:
            passed = apply_operator(spec.operator, actual, expected)

    if passed:
        message = "通过"
    elif not found:
        message = f"未取到目标值（path={spec.path or '-'}）"
    else:
        message = f"期望 {_describe(expected)}，实际 {_describe(actual)}"

    return RuleOutcome(
        rule_id=spec.id,
        target_type=spec.target_type,
        path=spec.path,
        operator=spec.operator,
        expected=expected,
        actual=actual if found else None,
        found=found,
        passed=passed,
        severity=spec.severity,
        message=message,
    )


def evaluate_rules(specs: List[RuleSpec], mode: str, context: Dict[str, Any]) -> EvaluationResult:
    """按 all/any 模式求值整组规则。

    - mode='all'：全部规则通过才算匹配
    - mode='any'：任一规则通过即算匹配
    """
    if mode not in ("all", "any"):
        raise RuleError(f"不支持的规则组合模式: {mode}")

    if not specs:
        # 没有规则时只依据 HTTP 状态码判断：2xx 视为通过
        status = context.get("status_code")
        ok = isinstance(status, int) and 200 <= status < 300
        return EvaluationResult(
            matched=ok,
            mode=mode,
            outcomes=[],
            failed_rule_id=None,
            message="" if ok else f"HTTP {status} 非 2xx，且未配置任何规则",
        )

    outcomes = []
    for spec in specs:
        try:
            outcomes.append(evaluate_rule(spec, context))
        except RuleError as exc:
            outcomes.append(
                RuleOutcome(
                    rule_id=spec.id,
                    target_type=spec.target_type,
                    path=spec.path,
                    operator=spec.operator,
                    expected=spec.expected,
                    actual=None,
                    found=False,
                    passed=False,
                    severity=spec.severity,
                    message=f"规则求值错误: {exc}",
                )
            )

    passed_list = [o for o in outcomes if o.passed]
    failed_list = [o for o in outcomes if not o.passed]

    if mode == "all":
        matched = not failed_list
        failed = failed_list[0] if failed_list else None
    else:
        matched = bool(passed_list)
        failed = None if matched else (failed_list[0] if failed_list else None)

    if matched:
        message = "全部规则通过" if mode == "all" else "命中任一规则"
    else:
        message = failed.message if failed else "规则未通过"

    return EvaluationResult(
        matched=matched,
        mode=mode,
        outcomes=outcomes,
        failed_rule_id=failed.rule_id if failed else None,
        message=message,
    )
