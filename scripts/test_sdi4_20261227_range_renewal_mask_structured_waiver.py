#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-27 SDI-4 regression tests (insurance skill, both libraries).

Official SDI-4 finding A (premium_calculator.py, both libraries):
  "Renewal masking can discard an explicitly identified insurance period
   and accept the renewal period as coverage."

Official SDI-4 finding B (premium_calculator.py, both libraries):
  "Coverage verification accepts a duration range as a single verified
   duration, contradicting its documented rejection of ambiguous insurance
   periods."

Official SDI-4 finding C (plan_designer.py, both libraries):
  "Structured condition fields bypass the documented waiver policy and
   suppress explicitly waived requirements."

Plus the same-root-cause second implementation found by main (2026-12-27):
  the renewal-period resolver lived in plan_designer as a SECOND fact source
  (a raw-text regex in the ai library) while the china library read the
  structured duration_value unconditionally => the two libraries disagreed on
  265 renewal-bearing products (83 of them in the ai library).

Architecture under test:
  * ONE canonical duration-expression parser (premium_calculator):
    - role classification runs on the ORIGINAL text (no renewal masking),
    - explicit insurance-period labels bind their own duration,
    - range / alternative expressions are rejected wholesale (fail-closed).
  * ONE canonical renewal-period resolver (premium_calculator.
    _product_renewal_duration_years), reused by plan_designer.
  * ONE shared scoped restriction/waiver resolver (plan_designer.
    _clause_residual_conditions) used by BOTH the text channel and the
    structured-value channel.

NOTE: this file is a local maintenance tool (excluded from the published
artifact by the test_*.py rule in .clawhubignore).
"""

import os
import sys

import pytest

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import plan_designer as PD  # noqa: E402
import premium_calculator as PC  # noqa: E402


def _product(raw, value=None, unit="year", **extra):
    p = {"coverage_period": raw}
    if value is not None:
        p["coverage_period_duration_value"] = value
        p["coverage_period_duration_unit"] = unit
    p.update(extra)
    return p


# ── A · renewal masking must not swallow an explicit insurance period ──

@pytest.mark.parametrize("raw", [
    "保险期间1年保证续保20年",
    "保障期间1年保证续保20年",
    "承保期间1年保证续保20年",
])
def test_explicit_insurance_period_is_not_swallowed_by_renewal(raw):
    """显式标注的保险期间不得被续保跨度吃掉（官方 A）"""
    tokens = PC._canonical_coverage_duration_tokens(raw)
    assert tokens == [("year", 1)], tokens
    # 续保期 20 年**不得**被当成保险期间
    assert PC._verified_coverage_duration(_product(raw, 20)) == ("unverifiable", None)
    # 保险期间 1 年 + 结构化 value=1 ⇒ 可验证为 1 年
    assert PC._verified_coverage_duration(_product(raw, 1)) == ("years", 1)


@pytest.mark.parametrize("raw,expected", [
    # 「1年（保证续保20年）」：**1 年是保险期间**（须保留），20 年是续保期（须剥离）
    ("1年（保证续保20年）", [("year", 1)]),
    ("1年（可续保）", [("year", 1)]),
    # 纯续保表述（无独立保险期间）⇒ 不产出保险期间 token
    ("20年保证续保", []),
    ("保证续保20年", []),
    ("可续保至终身", []),
])
def test_renewal_period_is_not_the_insurance_period(raw, expected):
    """续保期不得被当成保险期间；纯续保表述不产出保险期间 token"""
    tokens = PC._canonical_coverage_duration_tokens(raw)
    assert tokens == expected, tokens


def test_renewal_cue_does_not_cross_clause_boundary():
    """续保线索不得跨子句绑定前一句的时长（官方 2026-12-16 契约）"""
    raw = "1年，可续保至终身"
    status, _ = PC._verified_coverage_duration(
        {"coverage_period": raw, "coverage_period_is_lifetime": True})
    assert status == "unverifiable", status


# ── B · ranges / alternatives must never be a single verified duration ──

@pytest.mark.parametrize("raw", [
    "1-5年", "1至5年", "1～5年", "1~5年", "1到5年", "1年-5年", "1年或5年",
    "10/20年", "10、20年",
])
def test_range_or_alternative_is_unverifiable(raw):
    """范围 / 择一表达式一律不可验证（官方 B）"""
    tokens = PC._canonical_coverage_duration_tokens(raw)
    assert tokens == [("unsupported", None)], tokens
    status, _ = PC._verified_coverage_duration(_product(raw, 5))
    assert status == "unverifiable", status


def test_plain_duration_still_verifies():
    """正常形态不受影响（反向回归：不得过度收紧）"""
    assert PC._verified_coverage_duration(_product("5年", 5)) == ("years", 5)
    assert PC._verified_coverage_duration(_product("1年", 1)) == ("years", 1)


def test_age_range_is_not_a_duration_range():
    """年龄区间 ≠ 保险期间区间（既有断言必须保持）"""
    assert PC._canonical_coverage_duration_tokens("0-65周岁") == [("age", 65)]
    assert PC._canonical_coverage_duration_tokens("至70周岁") == [("to_age", 70)]


# ── C · structured condition values must honour the shared waiver policy ──

@pytest.mark.parametrize("entry", [
    {"covered": True, "restriction": "无需指定医院"},
    {"covered": True, "condition": "不限社保目录"},
    {"covered": True, "restriction": "不受限"},
    {"covered": True, "eligibility": "无限制"},
])
def test_explicitly_waived_structured_value_does_not_suppress(entry):
    """明确豁免的结构化取值不得压制宣称（官方 C）"""
    assert PD._structured_entry_has_condition(entry) is False


@pytest.mark.parametrize("entry", [
    {"covered": True, "condition": "需二级以上公立医院"},
    {"covered": True, "restriction": "需指定二级以上公立医院"},
])
def test_unwaived_structured_restriction_still_suppresses(entry):
    """未豁免的真实限制仍须压制（不得过度放宽）"""
    assert PD._structured_entry_has_condition(entry) is True


def test_flat_non_condition_entry_is_unchanged():
    """既有扁平形态零漂移"""
    assert PD._structured_entry_has_condition(
        {"covered": True, "payment_status": "已承保"}) is False


@pytest.mark.parametrize("value", [None, False, "", []])
def test_empty_structured_value_is_not_a_condition(value):
    assert PD._structured_entry_has_condition(
        {"covered": True, "condition": value}) is False


def test_uninterpretable_structured_value_is_suppressed():
    """无法可靠解读的非文本取值 ⇒ fail-closed 压制"""
    assert PD._structured_entry_has_condition(
        {"covered": True, "condition": 123}) is True


# ── D · one canonical renewal-period resolver, identical in both libraries ──

@pytest.mark.parametrize("raw,expected", [
    ("1年（保证续保20年）", 20),
    ("1年（6年保证续保）", 6),
    ("1年（保证续保6年）", 6),
    ("20年保证续保", 20),
    ("6年保证续保", 6),
    ("1年（可续保）", None),
    ("1年（保证续保终身）", None),
    ("长期百万医疗保证续保", None),
])
def test_renewal_years_read_from_original_text(raw, expected):
    """续保年限只从原文经 canonical 解析器读出"""
    product = _product(
        raw,
        value=1 if raw.startswith("1年（") else expected,
        coverage_period_guaranteed_renewable=True,
        coverage_period_is_lifetime=False,
        coverage_period_parse_notes=None,
    )
    assert PD._renewal_duration_years(product) == expected, raw


def test_renewal_years_never_falls_back_to_the_insurance_period():
    """原文出现续保表述但读不出年限时，不得回落到保险期间年限"""
    product = _product(
        "1年（可续保）", value=1,
        coverage_period_guaranteed_renewable=True,
        coverage_period_parse_notes=None,
    )
    assert PD._renewal_duration_years(product) is None


def test_long_term_marker_outranks_numeric_marker():
    """long_term 标记优先于数值标记（顺序无关）"""
    base = dict(
        coverage_period_duration_unit="year",
        coverage_period_duration_value=1,
        coverage_period_is_lifetime=False,
        coverage_period_guaranteed_renewable=True,
    )
    assert PD._renewal_duration_years(dict(
        base, coverage_period_parse_notes=["long_term_with_guaranteed_renewable"])) is None
    assert PD._renewal_duration_years(dict(
        base, coverage_period_parse_notes=["guaranteed_renewable_20年"])) == 20
    assert PD._renewal_duration_years(dict(
        base,
        coverage_period_parse_notes=["long_term_with_guaranteed_renewable",
                                      "guaranteed_renewable_20年"])) is None
