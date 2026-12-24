#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-24 ClawHub public rescan regression tests (directional waiver binding).

Official SDI-4 finding covered:
  plan_designer.py — the waiver resolver matched restrictions **symmetrically**
  (any adjacent restriction counted as waived), so a waiver that applies to a
  following requirement ("无需预授权") also erased an **independent preceding**
  restriction ("需转诊") → the treatment claim became unconditional.

Official remediation:
  "Replace symmetric adjacency matching with directional, subject-bound waiver
   parsing: in this example, bind '无需' only to '预授权' and retain '需转诊'.
   Treat overlapping or unclear associations as unverified rather than removing
   restrictions, and use the same resolved conditions for claim generation and
   limitation reporting."

Architecture under test: ONE scoped resolver (`_clause_residual_conditions` +
`_waiver_binding`) that binds every restriction occurrence to the waiver that
actually negates it **by direction**; everything else stays a restriction
(fail-closed).

⚠ 本文件是**本地维护工具**（随 test_*.py 通配被 .clawhubignore 排除），
  不随发布产物分发、不在运行时白名单内。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402

TREATMENT_LEAF = "质子重离子治疗费用可报销"


def _product(leaves):
    return {"key_benefits": list(leaves), "highlights": ""}


def _markers(clause):
    return [marker for (_s, _e, marker) in PD._clause_residual_conditions(clause)]


def test_waiver_binds_only_to_its_own_following_requirement():
    """「无需预授权」只否定**其后**的预授权；前面的「需转诊」必须保留。"""
    markers = _markers("需转诊无需预授权")
    assert "预授权" not in markers, "「无需预授权」必须否定预授权这条限制"
    assert "需转诊" in markers, "独立的前置限制「需转诊」不得被顺带豁免"


def test_waived_requirement_is_not_a_condition():
    assert PD._clause_residual_conditions("无需预授权") == []
    assert PD._has_condition("无需预授权", 0, len("无需预授权")) is False


def test_prefix_waiver_does_not_reach_backwards():
    """前向豁免词不得否定其**之前**的限制（对称邻接已废除）。"""
    assert _markers("需转诊无需预授权")
    assert _markers("指定医院无需预授权")


def test_suffix_waiver_negates_preceding_restriction():
    """后向豁免词（「不受限」）否定其**之前**的限制。"""
    assert PD._clause_residual_conditions("指定医院不受限") == []


def test_overlap_still_negates():
    """跨度重叠仍是明确豁免（「不限社保」里的「限社保」）。"""
    assert PD._clause_residual_conditions("意外医疗不限社保") == []
    assert PD._clause_residual_conditions("不限社保目录") == []
    assert PD._clause_residual_conditions("突破社保目录限制") == []


def test_independent_restriction_survives_unrelated_waiver():
    clause = "无需预授权，但仅限二级以上医院"
    assert PD._has_condition(clause, 0, len(clause)) is True


def test_reconciliation_path_keeps_independent_restriction():
    """对账通道：独立限制仍然压制该治疗手段。"""
    product = _product([TREATMENT_LEAF, "质子重离子治疗费用需转诊无需预授权"])
    assert "质子重离子" in PD._record_condition_keywords(product)


def test_reconciliation_path_not_over_tightened_for_pure_waiver():
    """对账通道：被明确豁免的限制不再压制（不得过度收紧）。"""
    product = _product([TREATMENT_LEAF, "质子重离子治疗费用无需预授权"])
    assert "质子重离子" not in PD._record_condition_keywords(product)


def test_unrelated_waiver_does_not_drop_other_restriction():
    clause = "可获得3年内不限次的电话医生咨询、以及3年内指定医院不指定专家的门诊预约"
    assert any(marker == "指定医院" for marker in _markers(clause))
