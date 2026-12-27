#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-28 SDI-4 regression tests (insurance skill, both libraries).

Official SDI-4 finding A (premium_calculator.py, both libraries):
  "Renewal binding can turn one-year coverage into verified lifetime coverage."
  remediation:
  "Bind directional renewal expressions such as 「可续保至」 to their following
   duration before considering reverse bindings. Reject ambiguous forward/reverse
   assignments rather than accepting a leftover lifetime token as verified
   coverage, and add regression tests for 「1年可续保至终身」 and
   「1年保证续保终身」 through both the canonical parser and the product-level
   coverage filter."

Official SDI-4 finding B (premium_calculator.py, both libraries):
  "The renewal-years parser returns month and day counts as years."
  remediation:
  "Preserve units when extracting renewal durations and normalize them under an
   explicit, conservative policy before returning years. If only whole-year
   guarantees are supported, reject month/day expressions rather than returning
   their counts."

Official SDI-4 finding C (plan_designer.py, both libraries):
  ai    : "Unrecognized structured eligibility conditions are treated as
          unrestricted, contradicting the documented fail-closed policy."
  china : "Structured hospital restrictions can be discarded despite the
          documented fail-closed condition policy."
  remediation:
  "Use an explicit condition-value schema and a resolver that distinguishes
   active restrictions, explicitly waived restrictions, and unknown or
   unsupported text. Treat unknown nonempty values as unresolved and suppress
   unconditional claims with a verification limitation … Pass the restriction
   field name into a key-aware schema validator and interpret hospital names,
   hospital lists, eligibility codes, and other supported values according to
   their field semantics. Treat nonempty unsupported or ambiguous restriction
   values as active or unverified restrictions."

Architecture under test:
  * ONE canonical renewal-role resolver (premium_calculator):
    - directional cues (「可续保至」) bind their FOLLOWING duration first,
    - a lifetime duration following a renewal cue is a RENEWAL duration,
    - ambiguous forward/reverse assignments are rejected (fail-closed).
  * ONE unit-aware renewal-years parser: only whole-year guarantees are
    supported; month/day expressions are unverifiable.
  * ONE key-aware structured condition resolver (plan_designer): four states
    (absent / waived / active / unknown); only absent+waived may claim that a
    restriction does not exist; unknown is fail-closed (suppresses claims).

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


# ── A · renewal binding must never turn 1-year coverage into lifetime ──

@pytest.mark.parametrize("raw", [
    "1年可续保至终身",
    "1年保证续保终身",
])
def test_one_year_renewal_to_lifetime_is_not_lifetime_coverage(raw):
    """「1年可续保至终身」/「1年保证续保终身」⇒ 终身是**续保**期限，不是保险期间

    官方 A：one-year coverage 不得被说成 verified lifetime coverage。
    """
    tokens = PC._canonical_coverage_duration_tokens(raw)
    assert tokens == [("year", 1)], tokens
    # 产品级过滤器：声明终身的产品在原文只有「1年 + 续保至终身」⇒ 不可验证
    status, _years = PC._verified_coverage_duration(
        _product(raw, coverage_period_is_lifetime=True))
    assert status == "unverifiable", status
    # 原文确实写明 1 年保险期间 ⇒ 结构化 1 年可互相印证
    assert PC._verified_coverage_duration(_product(raw, 1)) == ("years", 1)


def test_renewal_to_lifetime_alone_is_not_an_insurance_period():
    """纯续保表述（「可续保至终身」）⇒ 不产出任何保险期间 token"""
    assert PC._canonical_coverage_duration_tokens("可续保至终身") == []


@pytest.mark.parametrize("raw,expected", [
    ("1年（保证续保20年）", [("year", 1)]),
    ("1年（可续保）", [("year", 1)]),
    ("20年保证续保", []),
    ("保证续保20年", []),
    ("1年，保证续保20年", [("year", 1)]),
    ("保险期间1年保证续保20年", [("year", 1)]),
])
def test_existing_renewal_contracts_are_unchanged(raw, expected):
    """既有续保口径零漂移（反向回归：不得过度收紧）"""
    tokens = PC._canonical_coverage_duration_tokens(raw)
    assert tokens == expected, tokens


# ── B · renewal years must be unit-aware ──

@pytest.mark.parametrize("raw", [
    "保证续保12个月",
    "保证续保24个月",
    "保证续保30天",
    "可续保至12个月",
])
def test_month_and_day_renewal_counts_are_not_years(raw):
    """月 / 天计数不得被当成年数（官方 B）"""
    assert PC._coverage_renewal_duration_years(raw) is None, raw


@pytest.mark.parametrize("raw,expected", [
    ("保证续保6年", 6),
    ("6年保证续保", 6),
    ("1年（保证续保20年）", 20),
])
def test_whole_year_renewal_is_still_readable(raw, expected):
    """整年续保年限照常读出（不得过度收紧）"""
    assert PC._coverage_renewal_duration_years(raw) == expected, raw


# ── C · structured condition values: explicit schema + key-aware resolver ──

@pytest.mark.parametrize("key,value", [
    ("hospital", "北京协和医院"),
    ("hospitals", ["北京协和医院"]),
    ("hospital_level", "二级以上"),
    ("eligibility_code", "A01"),
])
def test_restriction_keys_are_never_discarded(key, value):
    """限制键上的非空取值按**字段语义**解读（官方 C · china）"""
    state = PD._structured_condition_value_state(value, key)
    assert state == "active", (key, value, state)
    assert PD._structured_condition_value_present(value, key) is True
    entry = {"covered": True, key: value}
    assert PD._structured_entry_has_condition(entry) is True, entry


@pytest.mark.parametrize("value", [
    "以条款为准",
    "见保险条款",
])
def test_unknown_structured_value_is_fail_closed(value):
    """无法可靠解读的结构化取值 ⇒ unknown ⇒ fail-closed 压制（官方 C · ai）"""
    state = PD._structured_condition_value_state(value, "condition")
    assert state == "unknown", state
    assert PD._structured_condition_value_present(value, "condition") is True
    assert PD._structured_entry_has_condition(
        {"covered": True, "condition": value}) is True


@pytest.mark.parametrize("value", [
    "无需指定医院",
    "不限社保目录",
    "不受限",
    "无限制",
    "不适用",
])
def test_explicitly_waived_values_are_not_conditions(value):
    """**显式**豁免的取值仍然不构成限制（不得过度收紧）"""
    state = PD._structured_condition_value_state(value, "restriction")
    assert state == "waived", (value, state)
    assert PD._structured_condition_value_present(value, "restriction") is False


@pytest.mark.parametrize("value", [None, False, "", [], {}])
def test_empty_structured_values_are_absent(value):
    """空值 ⇒ absent（确实没有限制）"""
    assert PD._structured_condition_value_state(value, "condition") == "absent"
    assert PD._structured_condition_value_present(value, "condition") is False


def test_flat_non_condition_entry_is_unchanged():
    """既有扁平形态零漂移"""
    assert PD._structured_entry_has_condition(
        {"covered": True, "payment_status": "已承保"}) is False
