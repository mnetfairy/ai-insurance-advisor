# -*- coding: utf-8 -*-
"""2026-12-24 ClawHub 公开复扫回归测试（保险双库）。

官方 SDI-4 finding（ai-insurance-advisor v2.4.125 / insurance-advisor-china v2.4.119 ·
Excessive Agency · MEDIUM）原文：
  "Waived restrictions still suppress medical-treatment coverage, contradicting
   the documented waiver policy."

官方 remediation 原文：
  "Use the shared scoped restriction/waiver resolver in _has_condition and all
   authorization and reconciliation paths. Preserve independent, unwaived
   restrictions, and add regression tests confirming that '无需预授权' does not
   suppress otherwise affirmative treatment coverage while a separate applicable
   restriction still does."

被测架构：**唯一** canonical 解析器（`_clause_residual_conditions` +
`_waiver_negates_restriction`）—— `_has_condition` 必须**委派**给它，
授权通道（`_occurrence_is_affirmative`）与对账通道（`_record_flagged_keywords`）
共用同一份豁免语义（不再有第二处裸词表扫描）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402

TREATMENT_LEAF = "质子重离子治疗费用可报销"


def _product(leaves):
    return {"key_benefits": list(leaves), "highlights": ""}


def _src():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plan_designer.py")
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def test_waived_restriction_is_not_a_condition():
    """「无需预授权」= 该限制被明确豁免 → 不得再压制肯定授权。"""
    assert PD._has_condition("无需预授权", 0, len("无需预授权")) is False


def test_unwaived_restriction_still_suppresses():
    """未被豁免的限制 → 仍按「带条件」压制（fail-closed）。"""
    assert PD._has_condition("需转诊", 0, len("需转诊")) is True
    assert PD._has_condition("指定医院", 0, len("指定医院")) is True


def test_mixed_clause_keeps_independent_restriction():
    """同子句内既有豁免又有独立限制 → 独立限制保留 → 仍压制。"""
    clause = "无需预授权，但仅限二级以上医院"
    assert PD._has_condition(clause, 0, len(clause)) is True


def test_reconciliation_path_does_not_suppress_waived_clause():
    """对账通道：被豁免的限制不再压制该治疗手段。"""
    product = _product([TREATMENT_LEAF, "质子重离子治疗费用无需预授权"])
    assert "质子重离子" not in PD._record_condition_keywords(product)


def test_reconciliation_path_still_flags_separate_restriction():
    """对账通道：独立限制仍然压制该治疗手段。"""
    product = _product([TREATMENT_LEAF, "质子重离子治疗费用需转诊"])
    assert "质子重离子" in PD._record_condition_keywords(product)


def test_has_condition_delegates_to_canonical_resolver():
    """源码级：`_has_condition` 内不得再有裸词表扫描（架构约束）。"""
    body = _src().split("def _has_condition(", 1)[1].split("\ndef ", 1)[0]
    assert "_clause_residual_conditions(" in body
    assert "for m in _CONDITION_MARKERS" not in body
