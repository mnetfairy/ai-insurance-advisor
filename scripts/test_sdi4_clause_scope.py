#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_sdi4_clause_scope.py — 官方 SDI-4（2026-12-03 公开复扫）信息性语境
**完整语义子句**口径回归测试（两库同文）。

被审报告（ClawHub 公开复扫 2026-12-03 · scanner 2.13.7）：
  · ai-insurance-advisor   v2.4.68 · SDI-4 Excessive Agency · MEDIUM · score 56
  · insurance-advisor-china v2.4.65 · SDI-4 Excessive Agency · MEDIUM · score 56

官方 finding 原文（ai）：
  "_occurrence_context truncates context at neighboring treatment occurrences,
   so _occurrence_informational_context does not actually inspect the whole
   clause. For example, introductory text such as 「介绍质子重离子和CAR-T治疗报销」
   can lose 「介绍」 from the CAR-T context while retaining 「报销」, allowing an
   informational mention to generate a coverage claim. ... a separately
   generated limitation does not prevent the misleading claim."

官方 remediation 原文（要点）：
  "Calculate informational context using the complete semantic clause
   containing each treatment occurrence, bounded by punctuation and field-element
   boundaries—not neighboring treatment keywords. Keep the narrower occurrence
   window only for predicate binding, and reuse the full-clause informational
   decision in both claim generation and limitation reporting. Add regression
   tests for introductory markers before or after multiple treatments, ensuring
   informational text cannot produce coverage claims."

本测试锁定本轮**架构整改**的行为：
  ① 存在**单一 canonical 解析器** `_occurrence_clause_context()`；
  ② 信息性语境判定（宣称生成 + 限制报告两条通道）**共用**同一份完整子句作用域；
  ③ 介绍性文字（标记在**前**或**后**、夹在多个治疗手段之间）**不得**产出承保宣称；
  ④ 真实承保证言**必须**继续被认定（防过度收紧）。

用法：
    python3 scripts/test_sdi4_clause_scope.py
    python3 -m pytest -q scripts/test_sdi4_clause_scope.py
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


pd = _load_module("plan_designer_sdi4_clause_scope", "plan_designer.py")

TREATMENTS = ("质子重离子", "CAR-T", "靶向药")

# ── 官方点名 + 等价的**介绍性**语境 → 不得产出承保宣称 ──
INTRO_CLAUSES = (
    "介绍质子重离子和CAR-T治疗报销",          # 官方原文反例
    "介绍质子重离子与CAR-T治疗可报销",
    "质子重离子和CAR-T治疗报销介绍",
    "介绍质子重离子、CAR-T治疗报销",
    "咨询质子重离子和CAR-T治疗报销方式",
    "科普靶向药与CAR-T治疗报销",
    "解读质子重离子和靶向药治疗",
)

# ── 真实承保证言 → 必须继续被认定（防过度收紧）──
REAL_CLAUSES = (
    "含质子重离子治疗",
    "CAR-T治疗可报销",
    "含CAR-T治疗和靶向药",
    "质子重离子治疗可报销",
)


def _claims(text):
    product = {"name": "测试产品", "type": "医疗险", "highlights": text}
    return pd._medical_treatment_claims(product)


def test_canonical_clause_parser_exists():
    """**单一 canonical 解析器**必须存在（架构整改的硬性前提）。"""
    assert hasattr(pd, "_occurrence_clause_context"), "缺少 canonical 完整子句解析器"
    assert hasattr(pd, "_occurrence_informational_context"), "缺少信息性语境闸"


def test_introductory_text_cannot_authorize_coverage_claims():
    """介绍性文字**不得**产出治疗手段承保宣称（官方反例 + 等价场景）。"""
    for text in INTRO_CLAUSES:
        claims = _claims(text)
        for kw in TREATMENTS:
            assert kw not in claims, (
                f"介绍性语境不得产出承保宣称：{text!r} → {claims!r}")


def test_limitation_path_shares_the_same_full_clause_decision():
    """限制报告通道与宣称生成通道**共用**同一份完整子句作用域。"""
    product = {"name": "测试产品", "type": "医疗险",
               "highlights": "介绍质子重离子和CAR-T治疗报销"}
    for kw in ("质子重离子", "CAR-T"):
        assert pd._treatment_informational_only(product, kw), (
            f"限制通道必须同样识别介绍性语境：{kw}")


def test_real_coverage_assertions_preserved():
    """真实承保证言**必须**继续被认定（防过度收紧）。"""
    for text in REAL_CLAUSES:
        claims = _claims(text)
        assert claims, f"真实承保证言不得被误杀：{text!r}"


def test_clause_scope_is_not_truncated_by_neighbouring_treatments():
    """完整子句作用域**不受**邻近治疗手段关键词截断（回归守卫）。"""
    blob = "介绍质子重离子和CAR-T治疗报销"
    owner_blob, owner = pd._medical_fact_owner_map(
        {"name": "测试产品", "type": "医疗险", "highlights": blob})
    occurrences, _spans, _bound = pd._negation_context(blob, owner)
    assert occurrences, "事实源应识别出治疗手段出现位置"
    for occ in occurrences:
        ctx = pd._occurrence_context(blob, occ, occurrences, owner)
        # 完整子句里必须**保留**「介绍」；邻近窗口可以丢掉（那是谓词绑定的范围）
        assert "介绍" in (ctx["clause_head"] or "") + (ctx["clause_tail"] or ""), (
            f"完整子句不得丢失介绍性标记：{occ}")
        assert pd._occurrence_informational_context(ctx), (
            f"完整子句里的介绍性语境必须被识别为信息性：{occ}")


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
