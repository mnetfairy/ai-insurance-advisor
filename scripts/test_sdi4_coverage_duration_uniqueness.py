#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 回归测试：承保期间必须**恰好一个**独立时长（官方结构级修法）。

官方 finding 原文（china v2.4.92 · scripts/premium_calculator.py L343-358）：
  "Coverage-duration verification accepts conflicting durations despite promising
   to accept only a single unambiguous insurance period."

官方 explanation 原文：
  "The docstring at L0313–L0318 requires a single, explicit insurance period, but
   L0343 checks only the first non-renewal duration and L0352–L0358 never reject
   additional independent durations. For example, coverage_period='20年（保险期间1年）'
   with structured unit='year', value=20, and no quality marker is accepted as
   verified 20-year coverage."

官方 remediation 原文：
  "Require exactly one independent insurance-duration match after excluding
   guarantee-renewal expressions, and require that match to agree with the
   structured value. Reject conflicting or ambiguous raw periods as unverifiable,
   and add regression tests containing multiple non-renewal durations."

纪律：**结构级修法**（恰好一个 + 取值相等），不是词表补丁。

⚠ 本文件是**本地维护工具**（随 test_*.py 通配被 .clawhubignore 排除），
  不随发布产物分发、不在运行时白名单内。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import premium_calculator as PC  # noqa: E402


def _product(raw_period, value, unit="year"):
    return {
        "name": "测试产品",
        "coverage_period": raw_period,
        "coverage_period_duration_unit": unit,
        "coverage_period_duration_value": value,
        "coverage_period_parse_quality": None,
        "coverage_period_is_lifetime": False,
    }


def _assert_unverifiable(raw_period, value=20, unit="year"):
    status, years = PC._verified_coverage_duration(_product(raw_period, value, unit))
    assert status == "unverifiable", (
        "含多个独立时长的承保期间必须判「无法验证」，实际：%r/%r（原文 %r）"
        % (status, years, raw_period)
    )


def _assert_verified_years(raw_period, value=20, unit="year"):
    status, years = PC._verified_coverage_duration(_product(raw_period, value, unit))
    assert status == "years" and years == value, (
        "单一且与结构化取值一致的承保期间应当可验证，实际：%r/%r（原文 %r）"
        % (status, years, raw_period)
    )


# ── 1. 多时长文本必须拒绝（逗号分隔 / 括号内）──────────────────────────


@pytest.mark.parametrize("raw_period", [
    "20年（保险期间1年）",      # 官方 explanation 点名的场景
    "30年，20年",                # 逗号分隔
    "30年,20年",                # 半角逗号
    "20年、30年",                # 顿号
    "20年或30年",               # 「或」
    "20年/30年",                # 斜杠
    "20年（30年）",             # 括号内
    "20年 30年",                # 空格分隔
])
def test_t1_multiple_independent_durations_are_rejected(raw_period):
    _assert_unverifiable(raw_period)


def test_t2_official_example_is_rejected():
    """官方 explanation 点名的场景：coverage_period='20年（保险期间1年）' ⇒ 拒绝。"""
    product = _product("20年（保险期间1年）", 20)
    assert PC._raw_duration_matches_structured(product, "year", 20) is False
    status, years = PC._verified_coverage_duration(product)
    assert status == "unverifiable" and years is None


def test_t3_same_value_twice_is_still_ambiguous():
    """两个独立时长即便取值相同也属歧义 ⇒ 拒绝（恰好一个）。"""
    _assert_unverifiable("20年，20年")


# ── 2. 单一且一致的时长仍可验证（不得过度收紧）─────────────────────────


@pytest.mark.parametrize("raw_period", ["20年", "20 年", "保险期间20年"])
def test_t4_single_matching_duration_is_verified(raw_period):
    _assert_verified_years(raw_period)


def test_t5_single_duration_must_equal_structured_value():
    """独立时长与结构化取值不一致 ⇒ 无法验证。"""
    _assert_unverifiable("30年", value=20)


# ── 3. 「保证续保」段被排除后仍按**恰好一个**判定 ────────────────────────


def test_t6_guaranteed_renewal_span_is_excluded():
    """「20年（保证续保20年）」⇒ 续保段被剥离后只剩一个独立保险期间 ⇒ 可验证。"""
    _assert_verified_years("20年（保证续保20年）")


def test_t7_renewal_only_text_has_no_insurance_period():
    """只有「20年保证续保」而无独立保险期间 ⇒ 不得当成保险期间 20 年。"""
    _assert_unverifiable("20年保证续保")


def test_t8_renewal_plus_extra_duration_is_rejected():
    """续保段 + 额外独立时长 ⇒ 仍有两个独立时长 ⇒ 拒绝。"""
    _assert_unverifiable("20年（保证续保30年），10年")


# ── 4. 变异测试：注入坏行为 ⇒ 断言必须变红 ──────────────────────────────


def _old_first_match_logic(product, unit, value):
    """旧实现（**注入的坏行为**）：只比对**第一个**独立时长。"""
    import re

    raw = product.get("coverage_period") if isinstance(product, dict) else None
    if not isinstance(raw, str):
        return False
    text = re.sub(r"\s+", "", raw)
    if not text or text.lower() == "none" or text in ("未明确", "按约定"):
        return False
    if any(sep in text for sep in ("/", "／", "、", "或", "|")):
        return False
    if unit != PC._COVERAGE_PERIOD_UNIT_YEAR:
        return False
    year_matches = list(re.finditer(r"(?<!\d)(\d+)年", text))
    if not year_matches:
        return False
    renewal_spans = [
        match.span()
        for match in re.finditer(r"保证续保\d+年|\d+年保证续保", text)
    ]
    insurance_years = [
        match for match in year_matches
        if not any(start <= match.start() < end for start, end in renewal_spans)
    ]
    if not insurance_years or int(insurance_years[0].group(1)) != value:
        return False
    renewal_years = [
        int(match.group(1) or match.group(2))
        for match in re.finditer(r"保证续保(\d+)年|(\d+)年保证续保", text)
    ]
    other_years = [
        int(match.group(1)) for match in year_matches if match not in insurance_years
    ]
    return not any(year not in renewal_years for year in other_years)


def test_mutation_a_first_match_logic_makes_the_guard_go_red(monkeypatch):
    """变异：恢复「只取第一个匹配」⇒ t1/t2 的断言必须变红。"""
    monkeypatch.setattr(
        PC, "_raw_duration_matches_structured", _old_first_match_logic
    )
    with pytest.raises(AssertionError):
        _assert_unverifiable("20年（保险期间1年）")


def test_mutation_b_dropping_the_count_check_makes_the_guard_go_red(monkeypatch):
    """变异：去掉「恰好一个」检查（只看取值相等）⇒ 逗号分隔多时长必须变红。"""
    import re

    def broken(product, unit, value):
        text = re.sub(r"\s+", "", product.get("coverage_period") or "")
        matches = list(re.finditer(r"(?<!\d)(\d+)年", text))
        return bool(matches) and int(matches[0].group(1)) == value

    monkeypatch.setattr(PC, "_raw_duration_matches_structured", broken)
    with pytest.raises(AssertionError):
        _assert_unverifiable("30年，20年", value=30)


