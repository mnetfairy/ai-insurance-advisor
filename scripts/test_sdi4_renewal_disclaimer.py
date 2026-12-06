#!/usr/bin/env python3
"""SDI-4 回归：结构化承保判定**不得**把「续保类表述」当治疗除外。

官方 2026-12-06 公开复扫（ai-insurance-advisor v2.4.76）SDI-4 finding 原文：
  "Structured coverage validation treats renewal-disclaimer language as a
   treatment exclusion, contrary to the documented distinction."

remediation 原文（要点）：
  "Apply the shared renewal-phrase guard to each literal negation match in
   _structured_text_is_negative before treating it as exclusion evidence.
   Keep renewal status separate from treatment coverage, and add regression
   tests for covered=True with 「不保证续保」, genuine 「不保CAR-T治疗」
   exclusions, and records containing both; verify the resulting coverage
   claims and limitations end to end."

覆盖：
  ① 「不保证续保」不得判为否定（续保 ≠ 治疗除外）
  ② 真正的治疗除外「不保CAR-T治疗」仍必须判为否定
  ③ 同一记录两者共现 → 仍按治疗除外压制
  ④ 端到端：结构化 covered=True + 「不保证续保」→ 不得被压制
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402


def test_renewal_disclaimer_is_not_treatment_exclusion():
    """① 「不保证续保」不得当治疗除外证据。"""
    assert PD._structured_text_is_negative("不保证续保") is False
    assert PD._structured_text_is_negative("可能不保证续保") is False
    assert PD._structured_text_is_negative("康福重疾险可能不保证续保。") is False
    assert PD._structured_text_is_negative("续保不保证") is False


def test_genuine_treatment_exclusion_still_negative():
    """② 真正的治疗除外仍必须判为否定。"""
    assert PD._structured_text_is_negative("不保CAR-T治疗") is True
    assert PD._structured_text_is_negative("CAR-T治疗不保") is True


def test_record_with_both_renewal_and_exclusion_is_exclusion():
    """③ 同一记录两者共现 → 仍按治疗除外压制。"""
    assert PD._structured_text_is_negative("不保证续保，不保CAR-T治疗") is True
    assert PD._structured_text_is_negative("不保CAR-T治疗，续保不保证") is True


def test_covered_true_with_renewal_disclaimer_not_suppressed():
    """④ 端到端：covered=True + 「不保证续保」→ 不得被压制（可授权）。"""
    product = {
        "coverage_items": {
            "CAR-T": {"covered": True, "payment_status": "不保证续保"},
        }
    }
    norm_kw = PD._normalize_treatment_identifier("CAR-T")
    states = PD._structured_authority_states(product, norm_kw)
    assert states == ["affirmative"], states
    assert PD._structured_authority_denies(product, "CAR-T") is False
    assert PD._structured_authority_resolves(product, "CAR-T") is True


def test_covered_true_with_real_exclusion_is_suppressed():
    """端到端：真实治疗除外仍须压制（不得放行）。"""
    product = {
        "coverage_items": {
            "CAR-T": {"covered": True, "payment_status": "不保CAR-T治疗"},
        }
    }
    assert PD._structured_authority_denies(product, "CAR-T") is True
    assert PD._structured_authority_resolves(product, "CAR-T") is False
