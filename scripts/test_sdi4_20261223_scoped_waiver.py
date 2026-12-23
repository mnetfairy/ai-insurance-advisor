# -*- coding: utf-8 -*-
"""2026-12-23 ClawHub public rescan regression tests (insurance skill).

Official SDI-4 finding covered:
  plan_designer.py — the cross-leaf condition channel applied a **clause-wide
  waiver exemption**: any "unrestricted / not required" cue appearing anywhere
  in a clause discarded *all* genuine coverage restrictions living in that same
  clause, so a restriction that coexists with an unrelated waiver phrase was
  silently dropped (and the treatment claim became unconditional).

Official remediation:
  "Replace the clause-wide waiver exemption with scoped interpretation that
   associates each waiver with the specific restriction it negates. Preserve
   independent restrictions in the same clause, and treat ambiguous
   associations as unverified rather than authorizing unconditional claims."

Architecture under test: ONE scoped resolver
(`_clause_residual_conditions` + `_waiver_negates_restriction`) that pairs every
restriction occurrence with the waiver occurrence that actually negates it
(overlap / adjacency only); everything else stays a restriction (fail-closed).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402

# 语料实测命中句：「不限次」只否定**次数**限制，「指定医院」是**另一条**真实限制
MIXED_CLAUSE = (
    "可获得3年内不限次的电话医生咨询、以及3年内指定医院不指定专家的门诊预约、"
    "住院协调及手术协调服务各一次"
)
TREATMENT_LEAF = "质子重离子治疗费用可报销"


def _product(leaves):
    return {"key_benefits": list(leaves), "highlights": ""}


def test_mixed_clause_keeps_independent_restriction():
    residual = PD._clause_residual_conditions(MIXED_CLAUSE)
    assert residual, (
        "the independent restriction (指定医院) must survive the unrelated "
        "waiver (不限次) instead of being discarded clause-wide")
    assert any(marker == "指定医院" for (_s, _e, marker) in residual)


def test_waiver_negates_only_its_own_restriction():
    assert PD._clause_residual_conditions("意外医疗不限社保") == []
    assert PD._clause_residual_conditions("不限社保目录") == []
    assert PD._clause_residual_conditions("突破社保目录限制") == []
    assert PD._clause_residual_conditions("无需预授权") == []


def test_plain_restrictions_are_still_detected():
    assert PD._clause_residual_conditions("仅限二级以上医院")
    assert PD._clause_residual_conditions("需转诊")
    assert PD._clause_residual_conditions("不限社保目录但仅限二级以上医院"), (
        "a restriction that follows an unrelated waiver must not be waived away")


def test_cross_leaf_channel_flags_treatment_when_waiver_is_unrelated():
    product = _product([TREATMENT_LEAF, MIXED_CLAUSE])
    flagged = PD._record_condition_keywords(product)
    assert "质子重离子" in flagged, (
        "a treatment authorized in another leaf must not be claimed "
        "unconditionally while an independent restriction is dropped")


def test_cross_leaf_channel_not_over_tightened_for_pure_waiver():
    product = _product([TREATMENT_LEAF, "不限社保目录，意外医疗不限社保范围100%报销"])
    flagged = PD._record_condition_keywords(product)
    assert "质子重离子" not in flagged, (
        "a fully waived clause is not a restriction — no over-tightening")
