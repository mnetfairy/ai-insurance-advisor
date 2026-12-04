#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_sdi4_service_and_notcovered.py — 官方 SDI-4（2026-12-04 公开复扫）
**服务类提及**与**「不保」除外**两条整改的回归测试（两库同文）。

被审报告（ClawHub 公开复扫 2026-12-04 · scanner 对当前公开版本）：
  · ai-insurance-advisor    v2.4.70 · SDI-4 Excessive Agency · MEDIUM · score 56
  · insurance-advisor-china v2.4.67 · SDI-4 Excessive Agency · MEDIUM · score 56

官方 finding 原文（ai）：
  "Service-only descriptions can authorize critical-illness coverage claims
   despite explicitly documenting that service mentions are not coverage
   evidence."

官方 remediation 原文（要点 · ai）：
  "Require typed, schema-validated evidence of an actual critical-illness
   insurance benefit, distinguishing service availability from coverage and
   payout obligations. Apply the same validation to text and structured
   identifiers, treating service-only or ambiguous descriptions as unverified
   and propagating a limitation into the final plan. Add regression tests for
   「重疾医疗服务」 and 「重疾保障服务」 in highlights."

官方 finding 原文（china）：
  "Medical-benefit generation can turn an explicit 「不保」 exclusion into an
   affirmative treatment-coverage claim."

官方 remediation 原文（要点 · china）：
  "Add 「不保」 to the shared exclusion vocabulary and propagate it into
   medical occurrence-level and record-level checks, with appropriate subject
   binding in both word orders. Distinguish 「不保证」 renewal language from
   treatment exclusions to avoid false positives. Add regression tests
   covering 「不保CAR-T治疗」, 「CAR-T治疗不保」, and conflicting statements
   across key_benefits and highlights; unresolved conflicts must not produce
   coverage claims."

本测试锁定本轮**架构整改**的行为：
  ① 「重疾医疗服务」/「重疾保障服务」/「重疾绿通服务」/「重疾一日赔服务」等
     **服务类提及** → **不得**授权重疾承保宣称
     （文本路径 + 结构化标识路径**同一** canonical 判定）；
  ② 真实承保证言（「重疾保障」「120种重疾」「重疾保险金给付责任」…）
     **必须**继续被认定（防过度收紧）；
  ③ 「不保」进**共享除外词表** → 医疗**出现级** + **记录级**双路径生效，
     **两种语序**（前置「不保CAR-T治疗」/ 后置「CAR-T治疗不保」）都压制；
  ④ 「不保证」（续保不保证）**不是**治疗除外 → 不得误压制真实承保宣称；
  ⑤ key_benefits 与 highlights 的**冲突**表述 → 未裁决前**不**产出承保宣称。

用法：
    python3 scripts/test_sdi4_service_and_notcovered.py
    python3 -m pytest -q scripts/test_sdi4_service_and_notcovered.py
"""

import importlib.util
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(SCRIPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd = _load_module("plan_designer_sdi4_service_notcovered", "plan_designer.py")

# 官方点名 + 语料实证的**服务类提及**（服务可得性 ≠ 承保责任）
SERVICE_ONLY_CLAUSES = (
    "重疾医疗服务",        # 官方点名
    "重疾保障服务",        # 官方点名
    "重疾绿通服务",        # 语料实证（本地产品库 31 处）
    "重疾一日赔服务",      # 语料实证（本地产品库 1 处）
    "重疾咨询服务",
)

# 真实承保证言（**必须**继续被认定 · 防过度收紧）
REAL_ASSERTIONS = (
    "重疾保障",
    "含120种重疾",
    "重疾保险金给付责任",
    "重疾住院医疗",
    "重疾额外关爱金",
)


def test_service_only_mentions_cannot_authorize_ci_coverage():
    """① 服务类提及 → 文本路径**不得**授权重疾承保宣称"""
    for clause in SERVICE_ONLY_CLAUSES:
        assert not pd._crx_ci_clause_is_affirmative(clause), (
            f"服务类提及不得授权重疾宣称：{clause}")
        assert not pd._crx_ci_clause_binds_coverage_subject(clause), (
            f"服务类提及不得绑定重疾承保主体：{clause}")


def test_service_only_structured_identifiers_share_the_same_verdict():
    """① 结构化标识路径**共用**同一 canonical 判定（官方 remediation 原文）"""
    for ident in ("重疾医疗服务", "重疾保障服务", "重疾绿通服务"):
        assert not pd._crx_ci_structured_identifier_binds_coverage_subject(
            ident), f"结构化标识同样不得绑定重疾承保主体：{ident}"


def test_real_coverage_assertions_are_preserved():
    """② 真实承保证言 → 必须继续被认定（防过度收紧）"""
    for clause in REAL_ASSERTIONS:
        assert pd._crx_ci_clause_is_affirmative(clause), (
            f"真实承保证言必须继续被认定：{clause}")


def test_not_covered_is_in_shared_exclusion_vocabularies():
    """③ 「不保」进共享除外词表（自由文本侧 + 结构化侧同源）"""
    assert "不保" in pd._NEG_MARKERS, "「不保」必须在自由文本除外词表"
    assert "不保" in pd._STRUCTURED_NEGATION_TOKENS, (
        "「不保」必须在结构化除外词表")


def test_not_covered_binds_treatment_in_both_word_orders():
    """③ 出现级：两种语序都把治疗手段判为除外"""
    for text in ("不保CAR-T治疗", "CAR-T治疗不保"):
        _occ, _spans, bound = pd._negation_context(text)
        assert bound, f"「不保」必须在出现级绑定治疗手段（语序）：{text}"


def test_not_covered_is_recorded_at_record_level():
    """③ 记录级：同一记录里的除外证据必须被收录"""
    rec = {"name": "测试产品B", "key_benefits": ["不保CAR-T治疗"]}
    assert "CAR-T" in pd._record_exclusion_keywords(rec), (
        "「不保」必须在记录级除外关键词里被收录")


def test_not_guaranteed_renewal_language_is_not_an_exclusion():
    """④ 「不保证」（续保不保证）→ 不是治疗除外"""
    _occ, _spans, bound = pd._negation_context("不保证续保")
    assert not bound, "「不保证」不得被当作治疗除外标记"


def test_conflicting_statements_produce_no_treatment_claim():
    """⑤ key_benefits ↔ highlights 冲突 → 未裁决前不产出承保宣称"""
    conflict = {
        "name": "测试产品C",
        "key_benefits": ["不保CAR-T治疗"],
        "highlights": ["CAR-T治疗可报销"],
    }
    claims = pd._medical_treatment_claims(conflict)
    assert "CAR-T" not in claims, (
        f"「不保」与肯定表述冲突时不得产出治疗承保宣称：{claims}")


def test_pure_exclusion_clause_produces_no_treatment_claim():
    """⑤ 纯除外条款不得转为承保宣称"""
    only_excluded = {"name": "测试产品D", "key_benefits": ["不保CAR-T治疗"]}
    claims = pd._medical_treatment_claims(only_excluded)
    assert "CAR-T" not in claims, f"纯除外条款不得转为治疗承保宣称：{claims}"


def test_genuine_affirmative_claim_is_preserved():
    """⑤ 真实肯定（无除外）仍应产出宣称（防过度收紧）"""
    ok = {"name": "测试产品E", "key_benefits": ["CAR-T治疗可报销"]}
    claims = pd._medical_treatment_claims(ok)
    assert "CAR-T" in claims, f"真实肯定表述仍应产出治疗承保宣称：{claims}"

# ══════════════════════════════════════════════════════════════════════
# 🆕 官方 SDI-4（2026-12-04 公开复扫 · ai v2.4.71 / china v2.4.68）remediation：
#   「The truncated coverage-binding window can turn service-only
#    descriptions into validated critical-illness coverage claims.」
#   remediation：「Keep the complete phrase available for semantic
#    validation and restrict only the permitted starting position of a
#    coverage term. Pass the full suffix and correct offsets to the
#    service-offer check, and require typed evidence distinguishing
#    insured benefits from ancillary services before authorizing claims.
#    Add regression tests for 「重疾额外保障服务」 and 「重疾额外医疗服务」
#    in highlights and in both dictionary and list structured entries,
#    verifying that service-only records remain unverified and produce a
#    limitation.」
#
# ⇒ 根因：绑定点定位窗口（GAP + MAX_TERM_LEN = 5 字）把「重疾额外保障服务」
#   截成「额外保障服」→ 服务类中心语「服务」被切掉 → 服务类提及反而授权。
#   修复：窗口**只**用于定位绑定点起点；服务类判定拿**完整后缀**。
# ══════════════════════════════════════════════════════════════════════

# 官方点名的「带修饰语」服务类提及（修饰语正好把「服务」推出 5 字窗口）
SERVICE_ONLY_WITH_MODIFIER_CLAUSES = (
    "重疾额外保障服务",      # 官方点名
    "重疾额外医疗服务",      # 官方点名
)


def test_service_only_with_modifier_cannot_authorize_ci_coverage():
    """⑥ 带修饰语的服务类提及 → 文本路径不得授权重疾承保宣称"""
    for clause in SERVICE_ONLY_WITH_MODIFIER_CLAUSES:
        assert not pd._crx_ci_phrase_binds_coverage_subject(clause), (
            f"服务类提及不得绑定重疾承保主体：{clause}")
        assert not pd._crx_ci_clause_binds_coverage_subject(clause), (
            f"服务类提及不得绑定重疾承保主体：{clause}")
        assert not pd._crx_ci_clause_is_affirmative(clause), (
            f"服务类提及不得授权重疾宣称：{clause}")


def test_service_only_highlights_stay_unverified_and_produce_limitation():
    """⑥ highlights 只有服务类提及 → 不得判 validated / allowed，须产出限制说明"""
    for clause in SERVICE_ONLY_WITH_MODIFIER_CLAUSES:
        product = {"name": "测试产品F", "highlights": clause}
        state = pd._crx_ci_claim_state(product)
        assert not state.get("validated"), (
            f"服务类提及不得判为已验证承保：{clause}")
        assert not state.get("allowed"), (
            f"服务类提及不得允许对外宣称：{clause}")
        assert state.get("unverified"), (
            f"服务类提及必须标为待核实：{clause}")
        assert state.get("limitation"), (
            f"服务类提及必须如实产出限制说明：{clause}")


def test_service_only_structured_entries_stay_unverified():
    """⑥ 结构化条目（dict 形态 / list 形态 / 裸串）→ 同样不得授权"""
    products = (
        {"name": "测试产品G",
         "coverage_items": {"重疾额外保障服务": {"covered": True}}},
        {"name": "测试产品H",
         "coverage_items": [{"name": "重疾额外保障服务", "covered": True}]},
        {"name": "测试产品I",
         "coverage_items": ["重疾额外保障服务"]},
    )
    for product in products:
        entries = pd._crx_ci_structured_entries(product)
        assert entries, "结构化条目必须被识别出来（否则本测试形同虚设）"
        for ident, _entry, _kind in entries:
            assert not pd._crx_ci_structured_identifier_binds_coverage_subject(
                ident), f"结构化标识同样不得绑定重疾承保主体：{ident}"
        state = pd._crx_ci_claim_state(product)
        assert not state.get("validated"), (
            f"结构化服务类条目不得判为已验证承保：{product.get('name')}")
        assert state.get("unverified"), (
            f"结构化服务类条目必须标为待核实：{product.get('name')}")
        assert state.get("limitation"), (
            f"结构化服务类条目必须如实产出限制说明：{product.get('name')}")


def test_real_ci_coverage_assertion_is_still_validated():
    """⑥ 真实承保证言仍须判为已验证（防过度收紧 · 窗口修复不得误伤）"""
    product = {"name": "测试产品J", "highlights": "120种重疾，保障责任清晰"}
    state = pd._crx_ci_claim_state(product)
    assert state.get("validated"), "真实承保证言必须继续判为已验证承保"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("[PASS] %s" % fn.__name__)
        except AssertionError as e:
            failed += 1
            print("[FAIL] %s → %s" % (fn.__name__, e))
    print("%d/%d 通过" % (len(fns) - failed, len(fns)))
    sys.exit(1 if failed else 0)
