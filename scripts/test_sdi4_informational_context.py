#!/usr/bin/env python3
"""
test_sdi4_informational_context.py — ClawHub 2026-12-01 公开复扫 SDI-4 回归测试

被审报告（ClawHub 公开复扫 2026-12-01）：
  · ai-insurance-advisor   v2.4.58 · SDI-4 Excessive Agency · MEDIUM · score 56
  · insurance-advisor-china v2.4.55 · SDI-4 Excessive Agency · MEDIUM · score 56

官方 finding 原文（ai）：
  "The critical-illness evidence validator checks nearby coverage terms but
   does not reject informational mentions: for example, highlights containing
   only 「重疾保障知识介绍」 can qualify as affirmative coverage evidence. In
   the absence of other blocking evidence, this can make _crx_ci_claim_state
   report validated coverage and generate unsupported claims such as
   「重疾保障，确诊即赔付N万」, potentially misleading insurance decisions."

官方 finding 原文（china）：
  "The critical-illness affirmative-evidence path checks for nearby coverage
   terms but does not reject informational mentions: for example, highlights
   containing only 「重疾保障知识介绍」 can satisfy the evidence check and cause
   _crx_ci_claim_state to mark coverage as validated."

官方 remediation 原文（两库同义）：
  "Reject informational, educational, consultation, and marketing contexts
   before accepting coverage evidence, using shared context checks across
   evidence paths; validate the schemas of authoritative fields. Add
   regression tests showing that 「重疾保障知识介绍」, 「重疾赔付案例介绍」,
   and equivalent informational text cannot independently authorize claims;
   when no valid evidence remains, propagate an explicit unverified limitation
   to the final plan."

本测试锁定本轮**架构整改**的行为：
  ① 单一 canonical 语境闸（共享上下文检查，所有证据路径共用）；
  ② 语境闸按**短语**作用域生效（中心语后置）→ 不误伤同子句真实保障表述；
  ③ 信息性 / 教育性 / 咨询性 / 营销性提及**不得**独立授权；
  ④ 无有效证据 → 必须传播显式 unverified 限制到最终方案。

用法：
    python3 scripts/test_sdi4_informational_context.py
退出码 0 = 全部通过。
"""

import importlib.util
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd = _load_module("plan_designer_sdi4_info", "plan_designer.py")


# ── 官方点名 / 等价的**信息性**提及 → **不得**独立授权 ──
INFORMATIONAL_CLAUSES = (
    "重疾保障知识介绍",     # 官方 ai / china 点名
    "重疾赔付案例介绍",     # 官方 china 点名
    "120种重疾科普",         # 官方 ai 点名（裸数量 + 信息性语境）
    "重疾知识介绍",
    "重疾科普",
    "重疾赔付案例",
    "重疾咨询",
    "重疾理赔案例",
    "重疾保障培训",
    "重疾保障课程",
    "重疾保障宣传",
    "重疾绿通服务",
    "重疾/轻症/特定疾病豁免",
)

# ── 真实承保证言 → **必须**继续被认定（防过度收紧）──
REAL_ASSERTION_CLAUSES = (
    "重疾保障包含100种重疾",
    "重大疾病保险金：120种重疾",
    "120种重疾保障",
    "重疾医疗600万",
    "重疾额外关爱金",
    "重疾多次赔付",
    "重大疾病保障",
    "120种重疾，含轻症保障",
)


def test_canonical_context_gate_exists_and_is_shared():
    """**单一 canonical 语境闸**必须存在，且被肯定证据路径共用。"""
    assert hasattr(pd, "_crx_ci_phrase_has_non_assertive_context"), "缺少语境闸"
    assert hasattr(pd, "_crx_ci_clause_has_only_non_assertive_context"), "缺少共享上下文检查"
    assert hasattr(pd, "_CRX_CI_NON_ASSERTIVE_HEADS"), "缺少信息性语境中心语表"
    assert pd._CRX_CI_NON_ASSERTIVE_HEADS, "信息性语境中心语表不得为空"
    # 非字符串 / 空输入 → fail-closed（**不**作数）
    assert pd._crx_ci_phrase_has_non_assertive_context(None) is True
    assert pd._crx_ci_phrase_has_non_assertive_context("") is True
    assert pd._crx_ci_clause_has_only_non_assertive_context(None) is True


def test_informational_mentions_cannot_authorize():
    """信息性 / 教育性 / 咨询性 / 营销性提及**不得**独立授权肯定宣称。"""
    for clause in INFORMATIONAL_CLAUSES:
        product = {"name": "测试产品", "type": "重疾险", "highlights": clause}
        assert not pd._crx_ci_text_affirmative_evidence(product), (
            f"信息性提及不得独立授权肯定宣称：{clause}")
        assert not pd._crx_ci_clause_is_affirmative(clause), (
            f"信息性提及不得构成肯定承保证据：{clause}")


def test_real_coverage_assertions_preserved():
    """真实承保证言**必须**继续被认定（防过度收紧）。"""
    for clause in REAL_ASSERTION_CLAUSES:
        product = {"name": "测试产品", "type": "重疾险", "key_benefits": [clause]}
        assert pd._crx_ci_text_affirmative_evidence(product), (
            f"真实承保证言不得被误杀：{clause}")


def test_mixed_informational_and_coverage_statement():
    """混合句：信息性部分**不得**授权；同句里的真实保障表述**仍**可授权。"""
    product = {"name": "测试产品", "type": "重疾险",
               "highlights": "重疾保障知识介绍"}
    assert not pd._crx_ci_text_affirmative_evidence(product), (
        "纯信息性 highlights 不得授权肯定宣称")

    product2 = {"name": "测试产品", "type": "重疾险",
                "key_benefits": ["重疾赔付案例介绍", "重疾保障包含100种重疾"]}
    assert pd._crx_ci_text_affirmative_evidence(product2), (
        "混合句里的真实承保证言必须继续生效")


def test_unverified_limitation_propagated_to_plan():
    """无有效证据 → 显式 unverified 限制必须传播到最终方案。"""
    product = {"name": "测试产品", "type": "重疾险",
               "highlights": "重疾保障知识介绍"}
    state = pd._crx_ci_claim_state(product)
    assert state.get("unverified") is True, "信息性证据必须判定 unverified"
    assert state.get("allowed") is not True, "信息性证据不得判定 allowed"
    assert state.get("limitation"), "信息性证据必须给出显式限制文案"

    kb = pd._crx_key_benefits(product, 500000, "standard") or ""
    assert "重疾保障" not in str(kb), (
        f"信息性证据不得产出重疾保障宣称：{kb!r}")


def test_evidence_paths_share_the_same_context_gate():
    """语境闸是**共享**的：结构化 / 文本路径口径一致。"""
    # 文本路径：信息性提及不授权
    text_product = {"name": "测试产品", "type": "重疾险",
                    "coverage_items": ["重疾保障知识介绍"]}
    assert not pd._crx_ci_text_affirmative_evidence(text_product), (
        "文本路径必须拒绝信息性提及")
    # 语境闸本身对同一条文本口径一致
    assert pd._crx_ci_clause_has_only_non_assertive_context("重疾保障知识介绍")
    assert not pd._crx_ci_clause_has_only_non_assertive_context("重疾保障包含100种重疾")


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"[PASS] {fn.__name__}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"[FAIL] {fn.__name__}: {type(exc).__name__}: {exc}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
