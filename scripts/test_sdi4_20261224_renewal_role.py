#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-24 ClawHub public rescan regression tests (renewal semantic role).

Official SDI-4 finding covered:
  premium_calculator.py — coverage verification could mistake a **guaranteed
  renewal** period for the insurance coverage period, contradicting its
  documented fail-closed separation of the two.

Official remediation:
  "Classify duration expressions by their semantic role before accepting them as
   insurance periods, including renewal wording with intervening terms such as
   '期间' and '期限'. Reject renewal-only or ambiguous text unless a separate,
   explicit insurance-period expression agrees with the structured fields."

Architecture under test: ONE canonical parser
(`_canonical_coverage_duration_tokens` + `_coverage_duration_token_role`)
that classifies every duration span by **semantic role** (renewal vs insurance
period) before accepting it.

⚠ 本文件是**本地维护工具**（随 test_*.py 通配被 .clawhubignore 排除），
  不随发布产物分发、不在运行时白名单内。
"""
import os
import sys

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


def test_renewal_period_with_intervening_term_is_not_coverage():
    """续保期间 / 续保期限（带间隔词）→ 语义角色 = 续保 ⇒ 不是保险期间。"""
    assert PC._canonical_coverage_duration_tokens("保证续保期间20年") == []
    assert PC._canonical_coverage_duration_tokens("保证续保期限为20年") == []
    assert PC._canonical_coverage_duration_tokens("续保期间20年") == []
    assert PC._canonical_coverage_duration_tokens("保证续保20年") == []


def test_renewal_only_text_is_unverifiable():
    """renewal-only 原文 ⇒ 不可验证（fail-closed），不得当成 20 年保险期间。"""
    assert PC._canonical_single_duration_matches("保证续保期间20年", "year", 20) is False
    assert PC._canonical_single_duration_matches("保证续保期限为20年", "year", 20) is False
    status, years = PC._verified_coverage_duration(_product("保证续保期间20年", 20))
    assert status == "unverifiable" and years is None


def test_separate_explicit_insurance_period_is_accepted():
    """另有**独立且明确**的保险期间表述且与结构化字段一致 ⇒ 仍可验证。"""
    text = "保证续保期间20年，保险期间至70周岁"
    assert PC._canonical_coverage_duration_tokens(text) == [("to_age", 70)]
    assert PC._canonical_single_duration_matches(text, "to_age", 70) is True


def test_insurance_period_with_renewal_elsewhere_is_kept():
    assert PC._canonical_coverage_duration_tokens(
        "保险期间至70周岁，保证续保至终身"
    ) == [("to_age", 70)]


def test_plain_insurance_period_unaffected():
    assert PC._canonical_coverage_duration_tokens("至70周岁") == [("to_age", 70)]
    assert PC._canonical_coverage_duration_tokens("20年") == [("year", 20)]
