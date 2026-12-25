#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-26 ClawHub public rescan regression tests (insurance skill).

Official SDI-4 finding #1 (plan_designer.py, both libraries):
  "An unrelated waiver can cause an explicitly waived restriction to remain
   active, contradicting the documented scoped-waiver policy."
  "Multiple independent waivers can leave an explicitly waived restriction
   active, contradicting the documented scoped-waiver policy."

Official remediation #1:
  "Resolve each waiver against its own restriction target, and distinguish
   unrelated or directionally incompatible waivers from genuinely conflicting
   associations. Remove a restriction when it has an unambiguous valid waiver,
   without allowing unrelated 'reject' results to interfere ..."

Official SDI-4 finding #2 (premium_calculator.py):
  "Coverage verification can accept a fractional duration as a longer
   whole-year period, contradicting its promise of strict agreement between
   raw and structured coverage durations."

Official remediation #2:
  "Recognize complete numeric duration expressions before validating them, and
   explicitly reject fractional or otherwise unsupported numeric formats rather
   than matching integer substrings. Require supported numeric boundaries and
   agreement between the entire raw ..."

Architecture under test:
  * ONE canonical scoped resolver (plan_designer._resolve_waiver_association)
    that resolves each waiver against its OWN restriction target and classifies
    the relation as negated / nonparticipant / ambiguous (fail-closed).
  * ONE canonical duration parser (premium_calculator.
    _canonical_coverage_duration_tokens) that recognizes COMPLETE numeric
    expressions and explicitly rejects fractional / unsupported formats.

NOTE: this file is a local maintenance tool (excluded from the published
artifact by the test_*.py rule in .clawhubignore).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402
import premium_calculator as PC  # noqa: E402


def _markers(clause):
    return [marker for (_s, _e, marker) in PD._clause_residual_conditions(clause)]


def test_unrelated_waiver_does_not_revive_an_explicitly_waived_restriction():
    """「不限社保目录」明确豁免社保目录限制；同句另一个**无关**豁免词
    （「无需预授权」，方向相反 → 明确指向别的限制）**不得**让已豁免的限制复活。"""
    markers = _markers("不限社保目录，无需预授权")
    assert "限社保" not in markers, (
        "an unrelated waiver must not resurrect an explicitly waived restriction")
    assert "社保目录" not in markers, (
        "an unrelated waiver must not resurrect an explicitly waived restriction")
    assert markers == [], (
        "every restriction in this clause is explicitly waived")


def test_independent_restriction_still_survives_an_unrelated_waiver():
    """未与除外词建立归属的限制仍保留（fail-closed）→ 仍压制无条件宣称。"""
    markers = _markers("不限社保目录但仅限二级以上医院")
    assert "仅限" in markers or "二级以上" in markers, (
        "a restriction that is not associated with any waiver must stay active")
    clause = "不限社保目录但仅限二级以上医院"
    assert PD._has_condition(clause, 0, len(clause)) is True


def test_waived_requirement_is_not_a_condition():
    assert PD._clause_residual_conditions("无需预授权") == []
    assert PD._has_condition("无需预授权", 0, len("无需预授权")) is False


def test_unwaived_restriction_still_suppresses():
    assert PD._has_condition("需转诊", 0, len("需转诊")) is True
    assert PD._has_condition("指定医院", 0, len("指定医院")) is True


def test_fractional_duration_is_rejected_not_truncated():
    """「1.5年」= 1.5 年 ⇒ **不可验证**；旧口径会截成整数子串「5年」⇒ 误认 5 年。"""
    tokens = PC._canonical_coverage_duration_tokens("1.5年")
    assert ("year", 5) not in tokens, (
        "a fractional duration must never be truncated to an integer substring")
    assert all(kind != "year" for kind, _value in tokens), (
        "a fractional duration must be rejected, not converted to a year token")


def test_fractional_raw_period_cannot_verify_structured_years():
    product = {
        "coverage_period": "1.5年",
        "coverage_period_duration_unit": "year",
        "coverage_period_duration_value": 5,
    }
    status, years = PC._verified_coverage_duration(product)
    assert status == "unverifiable", (
        "raw 1.5年 must not verify a structured 5-year coverage period")
    assert years is None


def test_unsupported_numeric_format_is_rejected():
    product = {
        "coverage_period": "1,000年",
        "coverage_period_duration_unit": "year",
        "coverage_period_duration_value": 1000,
    }
    status, _years = PC._verified_coverage_duration(product)
    assert status == "unverifiable", (
        "a numeric format with separators is unsupported and unverifiable")


def test_supported_integer_duration_still_verifies():
    product = {
        "coverage_period": "20年",
        "coverage_period_duration_unit": "year",
        "coverage_period_duration_value": 20,
    }
    status, years = PC._verified_coverage_duration(product)
    assert status == "years" and years == 20
    assert PC._canonical_coverage_duration_tokens("20年") == [("year", 20)]
    assert PC._canonical_coverage_duration_tokens("至70周岁") == [("to_age", 70)]
