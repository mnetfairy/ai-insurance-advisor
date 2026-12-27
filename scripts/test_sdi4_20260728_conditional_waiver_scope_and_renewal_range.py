#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-28 SDI-4 regression tests (insurance skill, both libraries).

Official SDI-4 finding A (plan_designer.py, both libraries):
  ai    : "A recognized waiver can cause additional, unsupported conditions in
          the same field to be treated as waived."
  china : "A recognized waiver causes an entire structured condition value to be
          treated as waived, including unsupported additional requirements."
  remediation:
  "Parse condition values into independently scoped requirements and waivers, and
   track whether all substantive text has been interpreted. Return unknown and
   suppress unconditional claims whenever any nonempty requirement remains
   unsupported or ambiguously associated; waive only the specific requirement
   explicitly negated. Use the same resolved state for claim generation and
   limitation reporting, and add regression tests for mixed waivers."

Official SDI-4 finding B (premium_calculator.py, both libraries):
  ai    : "The renewal-duration parser can report a range's upper bound as a
          verified guarantee despite documenting fail-closed handling of
          ambiguous renewal durations."
  china : "The guaranteed-renewal helper returns an ordinary coverage duration as
          a guaranteed-renewal period without evidence of a renewal guarantee."
  remediation:
  "Validate the complete renewal-duration expression before extracting a numeric
   year count. Reject ranges, alternatives, unsupported numeric formats, and
   ambiguous bindings as unverifiable unless an explicit conservative
   interpretation is implemented; do not treat an upper-bound token as a
   standalone guarantee. Add regression tests for 「保证续保1-20年」,
   「保证续保1至20年」, 「保证续保1～20年」, and alternative durations."
  "Remove the fallback that derives guaranteed-renewal years solely from ordinary
   coverage-duration fields; return `None` when affirmative guarantee evidence is
   unavailable. Require a dedicated, verified guaranteed-renewal field or
   unambiguous guarantee wording, distinguishing guaranteed renewal from merely
   permitted renewal."

Architecture under test:
  * ONE canonical interpretation tracker (plan_designer): a condition value is
    split into independently scoped requirements (canonical `_split_clauses`);
    every clause must be fully covered by canonical restriction / waiver spans
    (`_occurrence_spans` / `_waiver_spans`), otherwise the value is `unknown`
    (fail-closed ⇒ claims suppressed) instead of `waived`.
  * ONE canonical coverage-expression validator (premium_calculator): ranges /
    alternatives are rejected BEFORE any numeric year is extracted, and the
    guaranteed-renewal fallback requires affirmative guarantee evidence.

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


def _product(raw=None, value=None, unit="year", **extra):
    p = {}
    if raw is not None:
        p["coverage_period"] = raw
    if value is not None:
        p["coverage_period_duration_value"] = value
        p["coverage_period_duration_unit"] = unit
    p.update(extra)
    return p


# ── A · structured condition values: only the explicitly negated requirement
#        may be waived; any uninterpreted requirement text ⇒ unknown ──

@pytest.mark.parametrize("value", [
    "不限社保目录，需提前通知",
    "无需指定医院，先备案",
])
def test_uninterpreted_requirement_text_is_not_waived(value):
    """命中一条豁免**不得**把整条取值一起放行（官方 finding A）"""
    state = PD._structured_condition_value_state(value, "condition")
    assert state == "unknown", (value, state)
    assert PD._structured_condition_value_present(value, "condition") is True
    # 授权通道（宣称）⇒ 必须压制无条件宣称
    assert PD._structured_entry_has_condition(
        {"covered": True, "condition": value}) is True


@pytest.mark.parametrize("value", [
    "不限社保目录需提前通知",
    "无需指定医院先备案",
])
def test_uninterpreted_requirement_text_without_separator_is_not_waived(value):
    """同一子句内未被解释的要求性文字同样不得被一起放行"""
    state = PD._structured_condition_value_state(value, "condition")
    assert state == "unknown", (value, state)
    assert PD._structured_condition_value_present(value, "condition") is True


@pytest.mark.parametrize("value,expected", [
    ("无需指定医院", "waived"),
    ("不限社保目录", "waived"),
    ("需二级以上公立医院", "active"),
    ("需指定医院", "active"),
    ("需二级以上公立医院，无需指定医院", "active"),
])
def test_existing_waiver_scope_contracts_are_unchanged(value, expected):
    """既有判定零漂移（不得过度收紧，也不得放宽）"""
    state = PD._structured_condition_value_state(value, "condition")
    assert state == expected, (value, state)
    present = PD._structured_condition_value_present(value, "condition")
    assert present is (expected in ("active", "unknown")), (value, state, present)


@pytest.mark.parametrize("value", [
    "不限社保目录，需提前通知",
    "无需指定医院",
    "需指定医院",
    "以条款为准",
])
def test_authorization_and_limitation_share_one_resolved_state(value):
    """授权通道与限制通道读**同一份**判定结果（无口径分叉）"""
    state = PD._structured_condition_value_state(value, "condition")
    present = PD._structured_condition_value_present(value, "condition")
    assert present is (state in ("active", "unknown")), (value, state, present)


def test_flat_non_condition_entry_is_unchanged():
    """既有扁平形态零漂移（payment_status 不是条件键）"""
    assert PD._structured_entry_has_condition(
        {"covered": True, "payment_status": "已承保"}) is False


# ── B · renewal duration: validate the WHOLE expression before extracting ──

@pytest.mark.parametrize("raw", [
    "保证续保1-20年",
    "保证续保1至20年",
    "保证续保1～20年",
    "保证续保20年/30年",
])
def test_range_or_alternative_renewal_is_not_a_guarantee(raw):
    """区间 / 择一 ⇒ 不可验证（区间上界**不是**独立保证）（官方 finding B）"""
    assert PC._coverage_renewal_duration_years(raw) is None, raw
    assert PC._canonical_coverage_duration_tokens(raw) == [("unsupported", None)], raw


@pytest.mark.parametrize("raw,expected", [
    ("保证续保20年", 20),
    ("保证续保6年", 6),
    ("20年保证续保", 20),
    ("6年保证续保", 6),
])
def test_whole_year_renewal_is_still_readable(raw, expected):
    """整年续保年限照常读出（不得过度收紧）"""
    assert PC._coverage_renewal_duration_years(raw) == expected, raw


@pytest.mark.parametrize("raw", [
    "可续保至终身",
    "长期百万医疗保证续保",
    "保证续保12个月",
    "保证续保30天",
])
def test_unverifiable_renewal_stays_none(raw):
    """读不出年限的续保表述 ⇒ None（不得回落）"""
    assert PC._coverage_renewal_duration_years(raw) is None, raw


def test_insurance_period_and_renewal_period_stay_separated():
    """保险期间 1 年 + 续保 20 年 ⇒ 两者不得互相吞并"""
    assert PC._canonical_coverage_duration_tokens("1年（保证续保20年）") == [("year", 1)]
    assert PC._coverage_renewal_duration_years("1年（保证续保20年）") == 20
    assert PC._canonical_coverage_duration_tokens("保险期间1年保证续保20年") == [("year", 1)]
    assert PC._coverage_renewal_duration_years("保险期间1年保证续保20年") == 20
    assert PC._canonical_coverage_duration_tokens("1-5年") == [("unsupported", None)]


def test_product_level_renewal_rejects_a_range():
    """产品级续保年限：区间 ⇒ None（不得取上界）"""
    product = _product(
        "保证续保1-20年", value=1,
        coverage_period_guaranteed_renewable=True,
    )
    assert PD._renewal_duration_years(product) is None


def test_ordinary_coverage_duration_is_not_a_guaranteed_renewal():
    """普通保险期间**不得**被当成保证续保年限（官方 china finding B）"""
    ordinary = _product(
        "30年", value=30,
        coverage_period_guaranteed_renewable=False,
    )
    assert PD._renewal_duration_years(ordinary) is None


def test_unambiguous_guarantee_wording_is_still_readable():
    """明确的保证续保表述 ⇒ 照常读出（不得过度收紧）"""
    product = _product(
        "1年（保证续保20年）", value=1,
        coverage_period_guaranteed_renewable=True,
    )
    assert PD._renewal_duration_years(product) == 20
