#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 回归：前缀式结构化除外（"excluded CAR-T"）不得被吞 + 否定式结构化重疾标识。

官方 2026-12-10 公开复扫（ai-insurance-advisor v2.4.86 · Excessive Agency · MEDIUM）

  finding 原文：
    "Prefix-form structured exclusions can be ignored, allowing a treatment
     coverage claim despite explicit exclusion evidence."
  explanation 原文：
    "…an entry such as covered_treatments=[\"excluded CAR-T\"] is normalized to
     \"excludedcar-t\"; identifier-boundary matching then fails and returns None
     before the recognized English exclusion is evaluated. With
     key_benefits=[\"含CAR-T治疗\"], the free-text exclusion scanner also misses
     the English negation, so the final benefits can still advertise CAR-T
     coverage."
  remediation 原文：
    "Parse recognized leading and trailing exclusion expressions before
     normalizing the treatment identifier, preserving identifier boundaries.
     Add a regression test combining \"excluded CAR-T\" in a structured
     authority field with affirmative CAR-T text, and verify that the final
     plan suppresses the claim and reports the limitation."

官方 2026-12-10 公开复扫（insurance-advisor-china v2.4.81 · Excessive Agency · MEDIUM）

  finding 原文：
    "L5325-L5333 can validate a negated structured benefit identifier as
     affirmative critical-illness coverage."
  explanation 原文：
    "…a dictionary entry such as coverage_items={\"不保重疾保险金\": true} passes
     coverage-subject binding, while _structured_value_state receives only True
     and never examines the negated key; record-level text scanning also omits
     dictionary keys. Consequently, _crx_ci_claim_state can mark this
     contradictory benefit as allowed…"
  remediation 原文：
    "Validate structured identifiers for negation and uncertainty in addition to
     informational context and subject binding before accepting their
     affirmative values. Combine identifier evidence with the value's decision
     state, suppress contradictory or unresolved entries, propagate a
     verification limitation, and add regression tests for negated dictionary
     keys with true values."

本文件的每条断言都**能真红**（每条都带**反向对照**）：
  ① 前缀式结构化除外 → 宣称通道必须压制 + 限制通道必须如实报告；
  ② 反向对照：去掉除外信号 → 同一份记录**必须**能宣称；
  ③ 标识边界反例（"CAR-TX excluded" / "excluded CAR-TX"）→ **不得**误压制 CAR-T；
  ④ 自由文本侧的英文否定 → 同样必须被认得（官方 finding 点名的漏检点）；
  ⑤ 否定式结构化重疾标识（否定键 + 值为 True）→ 不得授权重疾宣称；
  ⑥ 源码级守卫：前缀剥离必须**真的**接在「规范化之前」的那一步。

用法：
    python3 scripts/test_sdi4_prefix_exclusion.py
    python3 -m pytest -q scripts/test_sdi4_prefix_exclusion.py
退出码 0 = 全部通过。
"""

import ast
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plan_designer as pd  # noqa: E402
from test_audit_remediation import _ast_fn_src  # noqa: E402 同一套 AST 取函数体工具

PLAN_DESIGNER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "plan_designer.py")

# ── 官方场景：结构化权威字段里的前缀式除外 + 自由文本的肯定表述 ──
_SYNTH_BASE = {
    "name": "SDI4-SYNTH-前缀式除外",
    "type": "医疗险",
    "subtype": "百万医疗",
    "key_benefits": ["含CAR-T治疗"],
}

# ── 否定式结构化重疾标识（否定键 + 值为 True）──
_CI_BASE = {
    "name": "SDI4-SYNTH-否定式重疾标识",
    "type": "重疾险",
    "subtype": "重疾险",
    "key_benefits": ["重疾保险金"],
}


def _fn_ast(src, fname):
    """取函数的 AST（经 `_ast_fn_src` 定位）—— 源码级断言只看**真实代码**。"""
    _sig, body = _ast_fn_src(src, fname)
    assert body, "源码级：定位不到 %s 函数体" % fname
    fn = ast.parse(body).body[0]
    doc_node = None
    if (fn.body and isinstance(fn.body[0], ast.Expr)
            and isinstance(fn.body[0].value, ast.Constant)
            and isinstance(fn.body[0].value.value, str)):
        doc_node = fn.body[0]
    return fn, doc_node


def _fn_calls(src, fname, callee):
    """该函数体内是否**调用**了 callee（AST 判定 · 不看注释/docstring）。"""
    fn, doc = _fn_ast(src, fname)
    for node in ast.walk(fn):
        if node is doc:
            continue
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id == callee:
                return True
            if isinstance(f, ast.Attribute) and f.attr == callee:
                return True
    return False


# ==================================================================
# ① 前缀式结构化除外 → 宣称通道必须压制 + 限制通道必须如实报告
# ==================================================================
def test_prefix_form_structured_exclusion_suppresses_claim():
    # 反向对照：**没有**除外信号时必须能宣称（否则下面的断言是恒真的）
    allowed = pd._medical_treatment_claims(dict(_SYNTH_BASE))
    assert "CAR-T" in allowed, (
        "反向对照失败：未压制的记录本应能宣称 CAR-T，实际 %r" % (allowed,))

    denied = dict(_SYNTH_BASE)
    denied["covered_treatments"] = ["excluded CAR-T"]

    # 结构化裸串条目必须判 **negative**（显式除外）—— 不是 ambiguous、不是 None
    state = pd._structured_bare_string_state("excluded CAR-T", "car-t")
    assert state == "negative", (
        "前缀式除外未判为 negative（显式除外信号被吞）：%r" % (state,))

    claims = pd._medical_treatment_claims(denied)
    assert "CAR-T" not in claims, (
        "前缀式除外后仍对外宣称 CAR-T：%r" % (claims,))

    dec = pd._medical_treatment_decision(denied)
    assert dec["CAR-T"]["status"] == "suppressed", (
        "决定未把被压制的 CAR-T 判为 suppressed：%r" % (dec["CAR-T"],))
    assert dec["CAR-T"]["reason_code"], "决定缺少压制原因码：%r" % (dec["CAR-T"],)
    assert dec["CAR-T"]["reason"], "决定缺少限制理由：%r" % (dec["CAR-T"],)

    # 限制通道必须如实报告同一个治疗手段（官方 remediation：reports the limitation）
    lim = pd._medical_treatment_unverified_limitation(denied)
    assert lim and "CAR-T" in (lim.get("reason") or ""), (
        "限制通道未如实报告被压制的 CAR-T：%r" % (lim,))

    # 端到端：benefits 生成路径（对外宣称面）也不得出现被压制的治疗手段
    kb = pd.derive_medical_key_benefits(denied, "百万医疗保障")
    blob = kb if isinstance(kb, str) else json.dumps(kb, ensure_ascii=False)
    assert ("含%s治疗" % "CAR-T") not in blob, (
        "端到端：benefits 仍出现被压制的治疗手段：%r" % (blob[:300],))


# ==================================================================
# ② 标识边界反例 → **不得**误压制 CAR-T（官方 remediation：preserving boundaries）
# ==================================================================
def test_identifier_boundary_is_preserved():
    for boundary in ("CAR-TX excluded", "excluded CAR-TX", "CAR-TX 除外"):
        product = dict(_SYNTH_BASE)
        product["covered_treatments"] = [boundary]
        claims = pd._medical_treatment_claims(product)
        assert "CAR-T" in claims, (
            "标识边界被破坏：%r 误压制了 CAR-T（claims=%r）" % (boundary, claims))

    # 剥离函数本身的边界语义（文档化的六种形态）
    assert pd._strip_leading_negation("excluded CAR-T") == "CAR-T"
    assert pd._strip_leading_negation("excludes CAR-T") == "CAR-T"
    assert pd._strip_leading_negation("not covered CAR-T") == "CAR-T"
    assert pd._strip_leading_negation("excluded from CAR-T") == "CAR-T"
    # 「整串就是否定词」→ 不动（与尾部剥离对称）
    assert pd._strip_leading_negation("excluded") == "excluded"
    # 中文否定词走既有路径 → 零漂移
    assert pd._strip_leading_negation("不保CAR-T治疗") == "不保CAR-T治疗"


# ==================================================================
# ③ 自由文本侧的英文否定（官方 finding 点名的 free-text 漏检点）
# ==================================================================
def test_free_text_english_exclusion_is_recognized():
    product = {
        "name": "SDI4-SYNTH-自由文本英文除外",
        "type": "医疗险",
        "subtype": "百万医疗",
        "key_benefits": ["CAR-T excluded from reimbursement"],
    }
    claims = pd._medical_treatment_claims(product)
    assert "CAR-T" not in claims, (
        "自由文本侧的英文否定被漏检，仍宣称 CAR-T：%r" % (claims,))
    assert "CAR-T" in pd._record_exclusion_keywords(product), (
        "自由文本侧的英文否定未进入记录级除外集合：%r"
        % (pd._record_exclusion_keywords(product),))

    # 反向对照：肯定表述仍必须能宣称
    ok = {
        "name": "SDI4-SYNTH-自由文本肯定",
        "type": "医疗险",
        "subtype": "百万医疗",
        "key_benefits": ["含CAR-T治疗费用报销"],
    }
    assert "CAR-T" in pd._medical_treatment_claims(ok), (
        "反向对照失败：肯定表述本应能宣称 CAR-T，实际 %r"
        % (pd._medical_treatment_claims(ok),))


# ==================================================================
# ④ 否定式结构化重疾标识（否定键 + 值为 True）→ 不得授权重疾宣称
# ==================================================================
def test_negated_structured_identifier_is_not_affirmative():
    product = dict(_CI_BASE)
    product["coverage_items"] = {"不保重疾保险金": True}

    state = pd._crx_ci_structured_coverage_state(product)
    assert state == "contradictory", (
        "否定式结构化重疾标识未被判为 contradictory：%r" % (state,))

    claim = pd._crx_ci_claim_state(product)
    assert claim["allowed"] is False, (
        "否定式结构化重疾标识仍被当作肯定承保证据：%r" % (claim,))
    assert claim["limitation"], (
        "否定式结构化重疾标识未透出核验限制：%r" % (claim,))

    # 反向对照：肯定键 + 值为 True → 仍必须能授权（断言不恒真）
    ok = dict(_CI_BASE)
    ok["coverage_items"] = {"重疾保险金": True}
    assert pd._crx_ci_claim_state(ok)["allowed"] is True, (
        "反向对照失败：肯定键 + True 应当能授权重疾宣称：%r"
        % (pd._crx_ci_claim_state(ok),))


# ==================================================================
# ⑤ 存疑标识 → 不得授权（官方 remediation：negation **and** uncertainty）
# ==================================================================
def test_uncertain_structured_identifier_is_not_affirmative():
    product = dict(_CI_BASE)
    product["coverage_items"] = {"重疾保险金待核实": True}
    state = pd._crx_ci_structured_coverage_state(product)
    assert state == "ambiguous", (
        "存疑式结构化重疾标识未被压制：%r" % (state,))
    assert pd._crx_ci_claim_state(product)["allowed"] is False, (
        "存疑式结构化重疾标识仍被当作肯定承保证据：%r"
        % (pd._crx_ci_claim_state(product),))


# ==================================================================
# ⑥ 源码级守卫：前缀剥离必须**真的**接在「规范化之前」的那一步
# ==================================================================
def test_source_uses_leading_negation_strip_before_normalize():
    with open(PLAN_DESIGNER, "r", encoding="utf-8") as f:
        src = f.read()
    assert _fn_calls(src, "_structured_bare_string_state",
                      "_strip_leading_negation"), (
        "源码级：`_structured_bare_string_state` 未调用前缀否定剥离")
    assert _fn_calls(src, "_structured_bare_string_state",
                      "_strip_trailing_negation"), (
        "源码级：`_structured_bare_string_state` 未调用尾部否定剥离")
    # 剥离函数本身必须存在且被定义（防止「悄悄删掉修复」）
    _sig, body = _ast_fn_src(src, "_strip_leading_negation")
    assert body, "源码级：`_strip_leading_negation` 未定义"
    # 否定词表必须复用既有结构化词表（**不另造一套**）
    assert "_STRUCTURED_NEGATION_TOKENS" in body, (
        "源码级：前缀剥离未复用既有 `_STRUCTURED_NEGATION_TOKENS`")


def _run_all():
    failures = []
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("  [PASS] %s" % name)
            except AssertionError as e:
                failures.append((name, str(e)))
                print("  [FAIL] %s: %s" % (name, e))
    print("\n%d 项失败" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(_run_all())
