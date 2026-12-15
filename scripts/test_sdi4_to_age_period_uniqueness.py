#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 回归测试：to-age 保险期间的**全文唯一性**（单一 canonical 解析器）。

官方 finding 原文（ai v2.4.100 / china v2.4.93 · scripts/premium_calculator.py）：
  "The to-age coverage verifier accepts conflicting insurance periods despite
   promising to accept only a single unambiguous period."
  "Coverage verification accepts conflicting insurance periods despite
   promising a single unambiguous period."

官方 remediation 原文：
  "Validate the entire coverage-period text before accepting a to-age match.
   Require one unambiguous insurance-period expression consistent with the
   structured fields, reject additional independent year, month, day, lifetime,
   or age-limit durations, and distinguish explicitly identified
   guaranteed-renewal periods from insurance periods. Add regression tests
   showing that conflicting text such as '至70岁…' is rejected."

纪律（SDI-4 同 issueId 已复发多轮）：**改结构（单一 canonical 解析器）**，
禁词表补丁。本文件锁住的是**结构不变量**，不是某几个词：
  · 独立保险期间 token 必须**恰好一个**、类型一致、取值相等；
  · 任何**额外**独立时长（年 / 月 / 天 / 终身 / 年龄上限）⇒ 冲突 ⇒ 不可验证；
  · 「保证续保 / 可续保」类**明确续保**表达**不算**保险期间。

⚠ 本文件是**本地维护工具**（随 test_*.py 通配被 .clawhubignore 排除），
不随发布产物分发、不在运行时白名单内。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import premium_calculator as PC  # noqa: E402


def _product(raw_period, value, unit="to_age"):
    return {
        "name": "测试产品",
        "coverage_period": raw_period,
        "coverage_period_duration_unit": unit,
        "coverage_period_duration_value": value,
        "coverage_period_parse_quality": None,
        "coverage_period_is_lifetime": False,
    }


def _assert_unverifiable(raw_period, value=70, unit="to_age"):
    # ⚠ 必须传入 age：to_age 分支在 age 缺失时本就返回「无法验证」
    #   ⇒ 不传 age 会让断言失去区分力（变异测试也测不出东西）。
    status, years = PC._verified_coverage_duration(
        _product(raw_period, value, unit), 30
    )
    assert status == "unverifiable", (
        "冲突 / 歧义的保险期间必须判「无法验证」，实际：%r/%r（原文 %r）"
        % (status, years, raw_period)
    )


def _assert_verified(raw_period, value=70, unit="to_age", age=30):
    status, years = PC._verified_coverage_duration(
        _product(raw_period, value, unit), age
    )
    assert status == "years" and years == value - age, (
        "单一且与结构化取值一致的保险期间应当可验证，实际：%r/%r（原文 %r）"
        % (status, years, raw_period)
    )


# ── 1. 单一 to-age 表达仍可验证（不得过度收紧）──────────────────────────


@pytest.mark.parametrize(
    "raw_period", ["至70周岁", "至70岁", "保至70周岁", "至 70 周岁"]
)
def test_t1_single_to_age_period_is_verified(raw_period):
    _assert_verified(raw_period)


def test_t2_to_age_must_equal_structured_value():
    _assert_unverifiable("至80周岁", value=70)


# ── 2. 冲突文本必须拒绝（官方 finding 点名的场景）─────────────────────────


@pytest.mark.parametrize(
    "raw_period",
    [
        "至70周岁（保险期间20年）",   # 官方 explanation 点名的场景
        "至70周岁，20年",             # 额外独立年限
        "至70周岁 终身",              # 额外独立终身
        "至70周岁 30天",              # 额外独立天数
        "至70周岁 6个月",             # 额外独立月数
        "至70周岁/80岁",              # 年龄上限冲突
        "至70周岁 至80周岁",          # 两个独立 to-age
        "至70周岁，至70周岁",         # 同值重复同样属歧义
        "1年（可续保至100岁）",        # 保险期间与续保上限混杂
    ],
)
def test_t3_conflicting_to_age_text_is_rejected(raw_period):
    _assert_unverifiable(raw_period)


def test_t4_official_example_is_rejected():
    """官方 explanation 点名的场景：'至70周岁（保险期间20年）' ⇒ 拒绝。"""
    product = _product("至70周岁（保险期间20年）", 70)
    assert PC._raw_duration_matches_structured(product, "to_age", 70) is False
    status, years = PC._verified_coverage_duration(product)
    assert status == "unverifiable" and years is None


# ── 3. 明确续保表达不算保险期间 ──────────────────────────────────────────


def test_t5_renewal_span_is_excluded_from_to_age():
    """「至70周岁，保证续保20年」⇒ 续保段被剥离后只剩一个保险期间 ⇒ 可验证。"""
    _assert_verified("至70周岁（保证续保20年）")


def test_t6_renewal_only_text_has_no_insurance_period():
    """只有「保证续保至100岁」而无独立保险期间 ⇒ 不得当成保险期间。"""
    _assert_unverifiable("保证续保至100岁", value=100)


def test_t7_renewal_plus_extra_duration_is_rejected():
    """续保段 + 额外独立时长 ⇒ 仍有两个独立时长 ⇒ 拒绝。"""
    _assert_unverifiable("至70周岁（保证续保20年），30年")


# ── 4. 变异测试：注入坏行为 ⇒ 断言必须变红 ───────────────────────────────


def _old_first_match_logic(product, unit, value):
    """旧实现（**注入的坏行为**）：只比对**第一个** to-age 匹配。"""
    import re

    raw = product.get("coverage_period") if isinstance(product, dict) else None
    if not isinstance(raw, str):
        return False
    text = re.sub(r"\s+", "", raw)
    matches = re.findall(r"至\s*(\d+)\s*(?:周岁|岁)", text)
    return bool(matches) and int(matches[0]) == value


def test_mutation_a_first_match_logic_makes_the_guard_go_red(monkeypatch):
    """变异：恢复「只取第一个匹配」⇒ 冲突文本的压制断言必须变红。"""
    monkeypatch.setattr(
        PC, "_raw_duration_matches_structured", _old_first_match_logic
    )
    with pytest.raises(AssertionError):
        _assert_unverifiable("至70周岁（保险期间20年）")


def test_mutation_b_dropping_the_conflict_check_makes_the_guard_go_red(monkeypatch):
    """变异：取消「额外独立时长 ⇒ 冲突」检查 ⇒ 冲突文本必须变红。"""
    import re

    def broken(product, unit, value):
        text = re.sub(r"\s+", "", product.get("coverage_period") or "")
        matches = re.findall(r"至\s*(\d+)\s*(?:周岁|岁)", text)
        return bool(matches) and int(matches[0]) == value

    monkeypatch.setattr(PC, "_raw_duration_matches_structured", broken)
    with pytest.raises(AssertionError):
        _assert_unverifiable("至70周岁 终身")
