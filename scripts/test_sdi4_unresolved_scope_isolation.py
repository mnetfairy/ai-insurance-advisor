#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 回归：结构化条目的**未决标记**必须按**治疗手段作用域**隔离。

官方 2026-12-17 公开复扫（insurance-advisor-china v2.4.103 · Excessive Agency · MEDIUM）

  finding 原文：
    "Unresolved flags on unrelated treatment entries suppress the queried
     treatment's coverage claims."

  remediation 原文：
    "In both entry paths, immediately continue when
     _structured_identifier_decision_state() returns None, before checking
     unresolved flags. Apply all entry-level suppression checks only to entries
     matching the queried treatment. Add regression tests showing that
     unrelated unresolved entries do not suppress coverage, while matching
     unresolved entries still do, for both dictionary and list representations."

根因（未决标记如何跨治疗生效）：
  `_structured_authority_denies()` 的**两条 entry 路径**（dict / list）在拿到
  `_structured_identifier_decision_state()` 的决定状态后，**没有**先判 None
  （标识不指向被查询治疗手段）就继续走「未决裁决标记」检查
  （`_structured_entry_declares_unresolved()`）
  → **别的治疗手段**上的未决标记，把**当前被查询治疗手段**的宣称一并压掉
  → 过度压制（Excessive Agency 的另一面：把可保的说成不可保）。

修法（作用域隔离落在哪一层）：
  **canonical 决定层** —— 新增 `_structured_entry_suppression_verdict()`：
  entry 级压制判定的**唯一口径**（作用域闸写在持有未决标记判定的那一层里
  → 任何调用点都**不可能**在作用域闸之外走到未决标记检查 → 结构上不可能复发）。
  dict / list 两条 entry 路径**都**先过作用域闸（state is None → 立即跳过），
  再把未决标记判定交给 canonical 层；匹配条目收集也统一走 canonical 解析器判作用域。

本文件的每条断言都**能真红**（每条都带**反向对照**）。

用法：
    python3 scripts/test_sdi4_unresolved_scope_isolation.py
    python3 -m pytest -q scripts/test_sdi4_unresolved_scope_isolation.py
退出码 0 = 全部通过。
"""

import ast
import importlib.util
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd = _load_module("plan_designer_sdi4_scope_isolation", "plan_designer.py")

PLAN_DESIGNER = os.path.join(SCRIPT_DIR, "plan_designer.py")

_BASE = {
    "name": "SDI4-SYNTH-未决标记作用域隔离",
    "type": "医疗险",
    "subtype": "百万医疗",
    "key_benefits": ["含CAR-T治疗"],
}

_MATCHING = "CAR-T治疗"
_OTHER = "外购药"
_UNRESOLVED = {"covered": True, "conflict_resolved": False}


def _dict_product(entries):
    product = dict(_BASE)
    product["coverage_items"] = entries
    return product


def _list_product(entries):
    product = dict(_BASE)
    product["covered_treatments"] = entries
    return product


def _fn_source(src, name):
    """按函数名精确取函数源码（AST 精确匹配，不用子串）。"""
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(src, node) or ""
    return ""


def _fn_calls(src, fname, callee):
    body = _fn_source(src, fname)
    if not body:
        return False
    tree = ast.parse(body)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == callee:
                return True
            if isinstance(func, ast.Attribute) and func.attr == callee:
                return True
    return False


def _runtime_source():
    with open(PLAN_DESIGNER, "r", encoding="utf-8") as _stream:
        return _stream.read()


# ==================================================================
# ① dict 形态：不相关 entry 的未决标记 **不得** 压制被查询治疗手段
# ==================================================================
def test_dict_unrelated_unresolved_entry_does_not_suppress_coverage():
    product = _dict_product({
        _MATCHING: {"covered": True},
        _OTHER: dict(_UNRESOLVED),
    })
    assert pd._structured_authority_denies(product, "CAR-T") is False, (
        "不相关 entry 的未决标记仍压制了 CAR-T（过度压制）")
    claims = pd._medical_treatment_claims(product)
    assert "CAR-T" in claims, (
        "不相关 entry 的未决标记把 CAR-T 宣称压掉了：%r" % (claims,))

    # 反向对照：只有**匹配**的 entry 带未决标记 → 必须仍然压制
    matched = _dict_product({_MATCHING: dict(_UNRESOLVED)})
    assert pd._structured_authority_denies(matched, "CAR-T") is True, (
        "匹配 entry 的未决标记未压制 CAR-T（断言不恒真 / 修过头）")
    assert "CAR-T" not in pd._medical_treatment_claims(matched), (
        "匹配 entry 的未决标记未压制 CAR-T 宣称")


# ==================================================================
# ② list 形态：不相关 entry 的未决标记 **不得** 压制被查询治疗手段
# ==================================================================
def test_list_unrelated_unresolved_entry_does_not_suppress_coverage():
    product = _list_product([
        {"treatment": _MATCHING, "covered": True},
        {"treatment": _OTHER, **_UNRESOLVED},
    ])
    assert pd._structured_authority_denies(product, "CAR-T") is False, (
        "不相关 entry 的未决标记仍压制了 CAR-T（过度压制）")
    claims = pd._medical_treatment_claims(product)
    assert "CAR-T" in claims, (
        "不相关 entry 的未决标记把 CAR-T 宣称压掉了：%r" % (claims,))

    # 反向对照：只有**匹配**的 entry 带未决标记 → 必须仍然压制
    matched = _list_product([{"treatment": _MATCHING, **_UNRESOLVED}])
    assert pd._structured_authority_denies(matched, "CAR-T") is True, (
        "匹配 entry 的未决标记未压制 CAR-T（断言不恒真 / 修过头）")
    assert "CAR-T" not in pd._medical_treatment_claims(matched), (
        "匹配 entry 的未决标记未压制 CAR-T 宣称")


# ==================================================================
# ③ 作用域隔离必须**只**看标识指向，不看别的 entry 的值状态
# ==================================================================
def test_unrelated_entry_value_state_does_not_leak_across_treatments():
    # 不相关 entry 的**否定值**同样不得压制当前治疗手段
    product = _dict_product({
        _MATCHING: {"covered": True},
        _OTHER: {"covered": False},
    })
    assert pd._structured_authority_denies(product, "CAR-T") is False, (
        "不相关 entry 的否定值压制了 CAR-T")
    assert "CAR-T" in pd._medical_treatment_claims(product), (
        "不相关 entry 的否定值把 CAR-T 宣称压掉了")

    # 不相关 entry 的**显式已裁决**不得影响当前治疗手段（也不得反向解禁）
    resolved = _dict_product({
        _MATCHING: {"covered": True, "exclusion_resolved": True},
        _OTHER: {"covered": True, "conflict_resolved": False},
    })
    assert pd._structured_authority_denies(resolved, "CAR-T") is False, (
        "不相关 entry 的未决标记仍压制了 CAR-T")


# ==================================================================
# ④ 源码级守卫：作用域隔离必须落在 **canonical 决定层**
#    （禁止在两条 entry 路径里各自「少判一个标记」式的局部绕过）
# ==================================================================
def test_scope_isolation_lives_in_canonical_layer():
    src = _runtime_source()

    # ④-1 canonical 层必须存在，且必须承载未决标记判定
    verdict_body = _fn_source(src, "_structured_entry_suppression_verdict")
    assert verdict_body, "源码级：缺少 canonical entry 级压制判定层"
    assert _fn_calls(src, "_structured_entry_suppression_verdict",
                      "_structured_entry_declares_unresolved"), (
        "源码级：canonical 层未承载未决标记判定")

    # ④-2 canonical 层内部：作用域闸必须**先**于未决标记判定
    scope_at = verdict_body.find("if state is None:")
    unresolved_at = verdict_body.find("_structured_entry_declares_unresolved(")
    assert scope_at != -1 and unresolved_at != -1, (
        "源码级：canonical 层缺少作用域闸或未决标记判定")
    assert scope_at < unresolved_at, (
        "源码级：未决标记判定排在作用域闸之前（跨治疗误压制会复发）")

    # ④-3 压制路径的**两条** entry 路径都必须先过作用域闸，
    #      且**不得**再直接调用未决标记判定（否则又是并行逻辑）
    denies_body = _fn_source(src, "_structured_authority_denies")
    assert denies_body, "源码级：找不到 _structured_authority_denies"
    assert not _fn_calls(src, "_structured_authority_denies",
                          "_structured_entry_declares_unresolved"), (
        "源码级：_structured_authority_denies 仍直接调用未决标记判定（并行逻辑 / 局部绕过）")
    assert denies_body.count("_structured_entry_suppression_verdict(") >= 2, (
        "源码级：dict / list 两条 entry 路径未全部改走 canonical 作用域层")
    assert denies_body.count("_structured_identifier_decision_state(") >= 2, (
        "源码级：两条 entry 路径未复用 canonical 解析器判定作用域")
    assert denies_body.count("if state is None:") >= 2, (
        "源码级：作用域闸（state is None → 立即跳过）未覆盖两条 entry 路径")

    # ④-4 授权路径（匹配条目收集 / 状态收集）也必须走 canonical 解析器判作用域
    assert _fn_calls(src, "_structured_matching_entries",
                      "_structured_identifier_decision_state"), (
        "源码级：匹配条目收集未统一到 canonical 解析器")
    assert _fn_calls(src, "_structured_authority_states",
                      "_structured_identifier_decision_state"), (
        "源码级：状态收集未统一到 canonical 解析器")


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
    print("\\n%d 项失败" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(_run_all())
