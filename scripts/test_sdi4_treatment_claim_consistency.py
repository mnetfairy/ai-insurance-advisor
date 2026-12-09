#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 回归：治疗手段「宣称通道」与「限制通道」必须共用同一份 canonical 决定。

官方 2.4.79 复扫残余（ai-insurance-advisor v2.4.79 · MEDIUM · L2960-2988）：

  finding 原文：
    「Medical-treatment claims can remain published while the plan
      explicitly says they were suppressed.」
  remediation 原文：
    「Compute a shared per-treatment decision containing the final claim
      status, supporting evidence, unresolved evidence, and limitation reason;
      use it for both benefits generation and limitation reporting.
      If unresolved subject binding must suppress a treatment, enforce that
      decision in every claim-generation path.」

⇒ 单一事实源 = `_medical_treatment_decision(product)`（按治疗手段的决定）：
    status（最终宣称状态）/ reason_code / evidence（支撑证据）/
    unresolved（未决证据）/ reason（限制理由）。

本文件的每条断言都**能真红**（不允许「找不到就算过」）：
  ① 合成样本：产品**明示压制**某治疗手段 → 宣称通道**必须**压制它；
     反向对照：去掉压制 → 同一份记录**必须**能宣称（⇒ 断言不会恒真）。
  ② 真实样本：真实产品记录（references/products.json）+ 明示压制 → 同上。
  ③ 限制说明里的理由**逐字**取自同一份决定（限制通道不得另写一份文案）。
  ④ monkeypatch 决定 → 宣称通道与限制通道**同时**跟着变（同一事实源）。
  ⑤ 源码级（_ast_fn_src）：两条通道都**引用** canonical 决定；
     限制理由文案**不得**出现在限制通道里。
"""
import ast
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plan_designer as pd  # noqa: E402
from test_audit_remediation import _ast_fn_src  # noqa: E402  同一套 AST 取函数体工具

PRODUCTS_JSON = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "references", "products.json")
PLAN_DESIGNER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "plan_designer.py")

# 合成样本：同一份记录 + 一个**明示压制**的结构化条目
_SYNTH_BASE = {
    "name": "SDI4-SYNTH-明示压制",
    "type": "医疗险",
    "subtype": "百万医疗",
    "key_benefits": ["含CAR-T治疗费用报销"],
    "highlights": "含CAR-T治疗",
}
_SYNTH_DENY = {"CAR-T": {"covered": True, "payment_status": "不予给付"}}


def _fn_ast(src, fname):
    """取函数的 AST（经 `_ast_fn_src` 定位）—— 源码级断言只看**真实代码**。

    注释与 docstring 都不算「代码」⇒ 断言不会被文档糊弄（能真红）。
    """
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


def _fn_names(src, fname, name):
    """该函数体内是否**引用**了某个名字（AST 判定 · 不看注释/docstring）。"""
    fn, doc = _fn_ast(src, fname)
    for node in ast.walk(fn):
        if node is doc:
            continue
        if isinstance(node, ast.Name) and node.id == name:
            return True
        if isinstance(node, ast.Attribute) and node.attr == name:
            return True
    return False


def _fn_strings(src, fname, needle):
    """该函数体内是否内联了含 needle 的**字符串常量**（docstring 不算）。"""
    fn, doc = _fn_ast(src, fname)
    for node in ast.walk(fn):
        if node is doc:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if needle in node.value:
                return True
    return False


def _code_only(body):
    """去掉 docstring —— 源码级断言只看**真实代码**，不被注释/文档串糊弄。"""
    return re.sub(r'"""[\s\S]*?"""', "", body or "", count=1)


def _products():
    with open(PRODUCTS_JSON, "r", encoding="utf-8") as f:
        return json.load(f).get("products") or []


def _real_product_with_allowed_treatment():
    """真实语料里**确实在宣称**某个治疗手段的产品（用于真实样本）。"""
    for p in _products():
        claims = pd._medical_treatment_claims(p)
        if claims:
            return p, claims[0]
    raise AssertionError("真实语料里找不到任何宣称治疗手段的产品（样本前提不成立）")


# ==================================================================
# ① 合成样本：明示压制 → 宣称通道必须压制（带反向对照，能真红）
# ==================================================================
def test_synthetic_explicit_suppression_blocks_claim():
    # 反向对照：**没有**压制时必须能宣称（否则下面的断言是恒真的）
    allowed = pd._medical_treatment_claims(dict(_SYNTH_BASE))
    assert "CAR-T" in allowed, (
        "反向对照失败：未压制的记录本应能宣称 CAR-T，实际 %r" % (allowed,))

    denied = dict(_SYNTH_BASE)
    denied["treatment_coverage"] = dict(_SYNTH_DENY)
    claims = pd._medical_treatment_claims(denied)
    assert "CAR-T" not in claims, (
        "明示压制后仍对外宣称 CAR-T：%r" % (claims,))

    dec = pd._medical_treatment_decision(denied)
    assert dec["CAR-T"]["status"] == "suppressed", (
        "决定未把明示压制的 CAR-T 判为 suppressed：%r" % (dec["CAR-T"],))
    assert dec["CAR-T"]["reason_code"], "决定缺少压制原因码：%r" % (dec["CAR-T"],)
    assert dec["CAR-T"]["reason"], "决定缺少限制理由：%r" % (dec["CAR-T"],)

    # 限制通道必须如实报告同一个治疗手段
    lim = pd._medical_treatment_unverified_limitation(denied)
    assert lim and "CAR-T" in (lim.get("reason") or ""), (
        "限制通道未如实报告被压制的 CAR-T：%r" % (lim,))


# ==================================================================
# ② 真实样本：真实产品记录 + 明示压制 → 宣称通道必须压制（带反向对照）
# ==================================================================
def test_real_record_explicit_suppression_blocks_claim():
    product, kw = _real_product_with_allowed_treatment()
    # 反向对照：**未改动的真实记录**本应宣称该治疗手段
    base_claims = pd._medical_treatment_claims(product)
    assert kw in base_claims, (
        "反向对照失败：真实记录本应宣称 %s，实际 %r" % (kw, base_claims))

    # 在**真实记录**上加入明示压制（结构化条目自相矛盾）
    denied = dict(product)
    denied["treatment_coverage"] = {kw: {"covered": True,
                                          "payment_status": "不予给付"}}
    claims = pd._medical_treatment_claims(denied)
    assert kw not in claims, (
        "真实记录明示压制后仍对外宣称 %s：%r" % (kw, claims))

    dec = pd._medical_treatment_decision(denied)
    assert dec.get(kw, {}).get("status") == "suppressed", (
        "真实记录的决定未判 suppressed：%r" % (dec.get(kw),))

    lim = pd._medical_treatment_unverified_limitation(denied)
    assert lim and kw in (lim.get("reason") or ""), (
        "真实记录的限制通道未报告 %s：%r" % (kw, lim))

    # 端到端：benefits 生成路径（对外宣称面）也不得出现被压制的治疗手段
    kb = pd.derive_medical_key_benefits(denied, "百万医疗保障")
    blob = kb if isinstance(kb, str) else json.dumps(kb, ensure_ascii=False)
    assert ("含%s治疗" % kw) not in blob, (
        "端到端：benefits 仍出现被压制的治疗手段：%r" % (blob[:300],))


# ==================================================================
# ③ 限制说明的理由必须**逐字**取自同一份决定
# ==================================================================
def test_limitation_reason_is_taken_from_the_decision():
    denied = dict(_SYNTH_BASE)
    denied["treatment_coverage"] = dict(_SYNTH_DENY)
    dec = pd._medical_treatment_decision(denied)
    lim = pd._medical_treatment_unverified_limitation(denied)
    assert lim, "限制通道未产出限制说明"
    assert lim["reason"] == dec["CAR-T"]["reason"], (
        "限制理由不是决定里的那一句：limitation=%r decision=%r"
        % (lim["reason"], dec["CAR-T"]["reason"]))

    # 限制说明点名的治疗手段**不得**同时出现在宣称里
    claims = set(pd._medical_treatment_claims(denied))
    for name in pd._TREATMENT_CLAIMS:
        if name in (lim.get("reason") or "") and name in claims:
            raise AssertionError("限制说明与宣称矛盾：%s" % name)


# ==================================================================
# ④ 多类别限制必须全部披露（ClawHub 2026-12-08 security-audit）
# ==================================================================
def test_limitation_reports_all_suppressed_categories():
    product = {"name": "多限制医疗险"}
    original = pd._medical_treatment_decision
    fake_decision = {
        "质子重离子": {
            "status": "suppressed", "reason_code": "denied",
            "reason": "结构化条目对「质子重离子」的承保决定自相矛盾，待核实",
        },
        "CAR-T": {
            "status": "suppressed", "reason_code": "conditioned",
            "reason": "「CAR-T」附带指定医院及转诊条件，不作无条件宣称",
        },
        "靶向药": {
            "status": "suppressed", "reason_code": "subject_unclear",
            "reason": "「靶向药」肯定表述的保障主体不明确",
        },
        "外购药": {
            "status": "suppressed", "reason_code": "informational",
            "reason": "「外购药」仅出现在介绍语境，未构成承保授权",
        },
    }

    def fake_decision_fn(_product, authorized=None):
        return fake_decision

    pd._medical_treatment_decision = fake_decision_fn
    try:
        limitation = pd._medical_treatment_unverified_limitation(product)
    finally:
        pd._medical_treatment_decision = original

    assert limitation is not None, "多类别限制未生成披露"
    reason = limitation.get("reason") or ""
    for keyword in ("质子重离子", "CAR-T", "靶向药", "外购药"):
        assert keyword in reason, "限制披露遗漏 %s：%r" % (keyword, reason)
    for category_reason in (item["reason"] for item in fake_decision.values()):
        assert category_reason in reason, "限制披露遗漏完整类别理由：%r" % category_reason


# ==================================================================
# ⑤ monkeypatch：把决定换掉 → 两条通道必须**同时**跟着变（同一事实源）
# ==================================================================
def test_both_channels_follow_the_same_decision():
    product, kw = _real_product_with_allowed_treatment()
    original = pd._medical_treatment_decision
    sentinel = "SDI4-SENTINEL-限制理由（由 monkeypatch 注入）"

    def fake(product, authorized=None):
        return {kw: {"status": "suppressed", "reason_code": "denied",
                     "evidence": ["monkeypatch"], "unresolved": ["monkeypatch"],
                     "reason": sentinel}}

    pd._medical_treatment_decision = fake
    try:
        claims = pd._medical_treatment_claims(product)
        lim = pd._medical_treatment_unverified_limitation(product)
    finally:
        pd._medical_treatment_decision = original

    assert kw not in claims, (
        "宣称通道没有服从 monkeypatch 后的决定：%r" % (claims,))
    assert lim and lim.get("reason") == sentinel, (
        "限制通道没有服从同一份决定（限制理由被另行重算）：%r" % (lim,))


# ==================================================================
# ⑤ 源码级：两条通道都引用 canonical 决定；限制理由文案不得另写一份
# ==================================================================
def test_source_level_channels_use_the_canonical_decision():
    with open(PLAN_DESIGNER, encoding="utf-8") as f:
        src = f.read()

    # ① 两条通道都**调用** canonical 决定（AST 判定 · 注释/docstring 不算数）
    assert _fn_calls(src, "_medical_treatment_claims",
                     "_medical_treatment_decision"), (
        "宣称通道未调用 canonical 决定")
    assert _fn_calls(src, "_medical_treatment_unverified_limitation",
                     "_medical_treatment_decision"), (
        "限制通道未调用 canonical 决定")

    # ② 限制理由文案**只**允许存在于 canonical 决定里（不得在限制通道另写一份）
    assert not _fn_names(src, "_medical_treatment_unverified_limitation",
                         "_MEDICAL_TREATMENT_REASON_TMPL"), (
        "限制通道自行拼装限制理由（必须取自 canonical 决定）")
    assert not _fn_strings(src, "_medical_treatment_unverified_limitation",
                           "不作对外宣称"), (
        "限制通道内联了限制理由文案（必须取自 canonical 决定）")

    # ③ canonical 决定必须真的产出限制理由
    assert _fn_names(src, "_medical_treatment_decision",
                     "_MEDICAL_TREATMENT_REASON_TMPL"), (
        "canonical 决定未产出限制理由")


# ==================================================================
# ⑥ 决定覆盖记录里提到的每一个治疗手段（三态 · 载荷完整）
# ==================================================================
def test_decision_covers_every_mentioned_treatment():
    missing = []
    bad_payload = []
    for p in _products():
        text = pd._medical_fact_text(p)
        if not text:
            continue
        dec = pd._medical_treatment_decision(p)
        for kw in pd._TREATMENT_CLAIMS:
            if kw in text and kw not in dec:
                missing.append((p.get("name"), kw))
        for kw, d in dec.items():
            if set(d) != {"status", "reason_code", "evidence", "unresolved", "reason"}:
                bad_payload.append((p.get("name"), kw, "载荷字段不全"))
                continue
            if d["status"] not in ("allowed", "suppressed", "unresolved"):
                bad_payload.append((p.get("name"), kw, "status 非法"))
            if d["status"] == "suppressed" and not (d["reason"] and d["reason_code"]):
                bad_payload.append((p.get("name"), kw, "压制决定缺理由/原因码"))
            if d["status"] == "unresolved" and not d["unresolved"]:
                bad_payload.append((p.get("name"), kw, "未决决定缺未决证据"))
            if d["status"] == "allowed" and d["reason_code"] is not None:
                bad_payload.append((p.get("name"), kw, "宣称决定带压制原因码"))
    assert not missing, "决定未覆盖记录提到的治疗手段：%r" % (missing[:5],)
    assert not bad_payload, "决定载荷不合法：%r" % (bad_payload[:5],)


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("[PASS] %s" % fn.__name__)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("[FAIL] %s — %r" % (fn.__name__, exc))
    print("\n%d/%d 项通过" % (len(fns) - failed, len(fns)))
    sys.exit(1 if failed else 0)
