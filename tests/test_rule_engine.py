# -*- coding: utf-8 -*-
"""规则引擎单元测试：纯函数，无 IO。"""

import pytest

from app.services.rule_engine import (
    RuleError,
    RuleSpec,
    apply_operator,
    evaluate_rules,
    extract_by_path,
    parse_json_path,
)


class TestJsonPath:
    def test_simple_path(self):
        assert parse_json_path("$.code") == [("key", "code")]

    def test_nested_path(self):
        assert parse_json_path("$.data.items[0].status") == [
            ("key", "data"),
            ("key", "items"),
            ("index", 0),
            ("key", "status"),
        ]

    def test_root_only(self):
        assert parse_json_path("$") == []

    @pytest.mark.parametrize(
        "bad",
        [
            "code",              # 缺少 $
            "$.a[",             # 未闭合
            "$.a[x]",           # 非数字下标
            "$.a.",             # 尾部悬空
            "$.a..b",           # 连续点
            "$..",
            "$.a b",            # 非法字符
            "",
        ],
    )
    def test_invalid_paths_rejected(self, bad):
        with pytest.raises(RuleError):
            parse_json_path(bad)

    def test_extract_nested(self):
        data = {"data": {"items": [{"status": "ok"}]}}
        found, value = extract_by_path(data, "$.data.items[0].status")
        assert found is True
        assert value == "ok"

    def test_extract_missing(self):
        found, value = extract_by_path({"a": 1}, "$.b.c")
        assert found is False
        assert value is None

    def test_extract_index_out_of_range(self):
        found, _ = extract_by_path({"a": [1]}, "$.a[5]")
        assert found is False

    def test_extract_wrong_type(self):
        found, _ = extract_by_path({"a": 1}, "$.a.b")
        assert found is False

    def test_path_length_limit(self):
        with pytest.raises(RuleError):
            parse_json_path("$." + "a" * 600)


class TestOperators:
    def test_eq_numeric(self):
        assert apply_operator("eq", 200, 200) is True
        assert apply_operator("eq", 200, 500) is False

    def test_eq_string_vs_number_coerced(self):
        # "200" 与 200 应视为相等，避免 JSON 里类型不一致导致误报
        assert apply_operator("eq", "200", 200) is True

    def test_ne(self):
        assert apply_operator("ne", 200, 500) is True

    def test_gt_requires_numeric(self):
        assert apply_operator("gt", 100, 50) is True
        # 字符串与数字不可比较，不得因隐式转换产生错误结论
        assert apply_operator("gt", "100", 50) is False
        assert apply_operator("gt", "abc", 50) is False

    def test_gte_lt_lte(self):
        assert apply_operator("gte", 100, 100) is True
        assert apply_operator("lt", 49, 50) is True
        assert apply_operator("lte", 50, 50) is True

    def test_contains(self):
        assert apply_operator("contains", "system error", "error") is True
        assert apply_operator("contains", {"msg": "hello"}, "hello") is True

    def test_not_contains(self):
        assert apply_operator("not_contains", "all good", "error") is True

    def test_exists(self):
        assert apply_operator("exists", "x", None) is True
        assert apply_operator("exists", None, None) is False

    def test_not_exists(self):
        assert apply_operator("not_exists", None, None) is True

    def test_regex(self):
        assert apply_operator("regex", "HTTP 500", r"HTTP \d{3}") is True
        assert apply_operator("regex", "ok", r"HTTP \d{3}") is False

    def test_regex_length_limit(self):
        with pytest.raises(RuleError):
            apply_operator("regex", "x", "a" * 300)

    def test_regex_invalid_pattern(self):
        with pytest.raises(RuleError):
            apply_operator("regex", "x", "([unclosed")

    def test_in(self):
        assert apply_operator("in", 200, [200, 201]) is True
        assert apply_operator("in", 500, [200, 201]) is False
        assert apply_operator("in", "ok", ["ok", "fine"]) is True

    def test_len_eq_and_gte(self):
        assert apply_operator("len_eq", "abcd", 4) is True
        assert apply_operator("len_gte", "abcd", 4) is True
        assert apply_operator("len_gte", "ab", 4) is False

    def test_unknown_operator(self):
        with pytest.raises(RuleError):
            apply_operator("exec", 1, 1)


class TestEvaluateRules:
    def _ctx(self, **kwargs):
        base = {
            "status_code": 200,
            "latency_ms": 120,
            "headers": {"Content-Type": "application/json"},
            "body_text": '{"code": 200}',
            "body_json": {"code": 200, "data": {"items": [{"status": "ok"}]}},
        }
        base.update(kwargs)
        return base

    def test_all_mode_pass(self):
        specs = [
            RuleSpec(1, "http_status", "eq", None, 200),
            RuleSpec(2, "json_path", "eq", "$.code", 200),
        ]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is True
        assert result.failed_rule_id is None

    def test_all_mode_fail(self):
        specs = [
            RuleSpec(1, "http_status", "eq", None, 200),
            RuleSpec(2, "json_path", "eq", "$.code", 200),
            RuleSpec(3, "json_path", "eq", "$.code", 500),
        ]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is False
        assert result.failed_rule_id == 3

    def test_any_mode(self):
        specs = [
            RuleSpec(1, "json_path", "eq", "$.code", 500),
            RuleSpec(2, "json_path", "eq", "$.data.items[0].status", "ok"),
        ]
        result = evaluate_rules(specs, "any", self._ctx())
        assert result.matched is True

    def test_any_mode_all_fail(self):
        specs = [
            RuleSpec(1, "json_path", "eq", "$.code", 500),
            RuleSpec(2, "json_path", "eq", "$.nope", "x"),
        ]
        result = evaluate_rules(specs, "any", self._ctx())
        assert result.matched is False

    def test_no_rules_uses_2xx(self):
        result = evaluate_rules([], "all", self._ctx())
        assert result.matched is True

    def test_no_rules_non_2xx_fails(self):
        result = evaluate_rules([], "all", self._ctx(status_code=500))
        assert result.matched is False

    def test_response_time_rule(self):
        specs = [RuleSpec(1, "response_time", "lt", None, 500)]
        assert evaluate_rules(specs, "all", self._ctx(latency_ms=120)).matched is True
        assert evaluate_rules(specs, "all", self._ctx(latency_ms=900)).matched is False

    def test_header_rule(self):
        specs = [RuleSpec(1, "header", "contains", "Content-Type", "json")]
        assert evaluate_rules(specs, "all", self._ctx()).matched is True

    def test_header_rule_missing(self):
        specs = [RuleSpec(1, "header", "eq", "X-Token", "abc")]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is False
        assert result.outcomes[0].found is False

    def test_body_contains_rule(self):
        specs = [RuleSpec(1, "body_contains", "contains", None, "code")]
        assert evaluate_rules(specs, "all", self._ctx()).matched is True

    def test_json_path_missing_value(self):
        specs = [RuleSpec(1, "json_path", "eq", "$.missing", 1)]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is False
        assert result.outcomes[0].found is False

    def test_exists_operator_on_missing_path(self):
        specs = [RuleSpec(1, "json_path", "exists", "$.missing", None)]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is False

    def test_not_exists_operator_on_missing_path(self):
        specs = [RuleSpec(1, "json_path", "not_exists", "$.missing", None)]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is True

    def test_invalid_mode(self):
        with pytest.raises(RuleError):
            evaluate_rules([], "some", self._ctx())

    def test_rule_error_does_not_crash(self):
        specs = [RuleSpec(1, "json_path", "eq", "$.bad path", 1)]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is False
        assert "规则求值错误" in result.outcomes[0].message

    def test_no_eval_injection(self):
        """规则内容不得被当作代码执行。"""
        specs = [
            RuleSpec(1, "json_path", "eq", "$.__class__", "x"),
            RuleSpec(2, "json_path", "eq", "$['__class__']", "x"),
        ]
        result = evaluate_rules(specs, "all", self._ctx())
        assert result.matched is False
        assert all(not o.found for o in result.outcomes)
