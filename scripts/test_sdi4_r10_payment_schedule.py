#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 第 10 轮 · 缴费期「不可验证 ≠ 年交」+ 默认路径返回**真实**缴费期
   —— 参数化回归测试（ai / china 两库**逐字等价**）

官方 finding（两库同款 · ai v2.4.54 / china v2.4.51 · SDI-4 · Excessive Agency）：
  P1 `premium_calculator.py` · `_available_payment_terms()`
     finding:    Missing payment-schedule data is treated as verified support
                 for 年交, contradicting the documented exclusion policy.
     remediation: Return an empty list or an explicit unknown-schedule state
                 when neither field provides valid payment-schedule data.
                 Ensure explicit payment-term filtering excludes those products,
                 counts them as unverifiable, and raises PaymentTermError when
                 no products qualify. Test absent fields, empty or malformed
                 legacy fields, and a verified 年交 schedule to distinguish
                 unknown support from confirmed support.
  P2 `premium_calculator.py` · `calculate_all_premiums()` 默认分支
     finding:    The default calculation returns only an assumed annual payment
                 term despite promising all available payment terms.
     remediation: Populate available_terms using verified product
                 payment-schedule data rather than _DEFAULT_PAYMENT_TERMS. If
                 schedules are missing or invalid, explicitly mark schedule
                 information unavailable instead of calculating an assumed
                 option. Add tests asserting that default results contain
                 exactly the verified supported schedules, including products
                 that do not support 年交.
  P3 china 同款（unspecified-payment-term 分支）→ 与 P2 同一段代码 · 同一处置。

⚠ 本轮定性：**第 10 次复发** ⇒ 本文件是**结构性**回归（不是逐措辞断言）：
  组 1 · 缴费期解析矩阵（**参数化 · 组合式** · 缺字段 / 空 / 畸形 / 多值 /
       单值 / 兼容字段有值但为空 / 兼容字段畸形 …）
  组 2 · 默认路径（`payment_term=None`）→ **只出已验证的真实缴费期**
       （缺数据的产品 ⇒ 显式 `payment_schedule_unavailable` + **无任何报价**）
  组 3 · 显式指定缴费期 → 不支持者被排除并计入 `payment_term_filtered_out`；
       全部被排除 ⇒ 抛 `PaymentTermError`
  组 4 · **结构级**断言（AST）→ 缴费期解析**全仓只有一处** canonical 实现

运行：
    /opt/homebrew/bin/python3 -m pytest scripts/test_sdi4_r10_payment_schedule.py -q
"""

import ast
import os
import sys

import pytest

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(THIS_DIR)
if THIS_DIR not in sys.path:
    sys.path.insert(0, THIS_DIR)

import premium_calculator as PC  # noqa: E402


# ══════════════════════════════════════════════════════════════════════
# 组 1 · 缴费期解析矩阵（**参数化 · 组合式**）
#   (用例 id, 产品缴费期字段, 期望的 canonical 解析结果)
#   ⚠ 覆盖整类变体：多值 / 单值 / 空列表 / **缺字段** / 畸形值(非字符串) /
#     畸形类型 / 纯空白 / 兼容字段有值 / 兼容字段为空 / 兼容字段畸形 …
# ══════════════════════════════════════════════════════════════════════
PARSE_MATRIX = [
    # ── ① `payment_choices` 有效 ───────────────────────────────────────
    ("pc_multi", {"payment_choices": ["趸交", "10年", "20年"]},
     ["趸交", "10年", "20年"]),
    ("pc_single", {"payment_choices": ["10年"]}, ["10年"]),
    ("pc_annual_verified", {"payment_choices": ["年交"]}, ["年交"]),
    ("pc_dedup_keep_order", {"payment_choices": ["10年", "10年", "20年"]},
     ["10年", "20年"]),
    ("pc_partial_nonstr", {"payment_choices": [10, None, "20年"]}, ["20年"]),
    ("pc_strip_whitespace", {"payment_choices": [" 10年 ", "20年"]},
     ["10年", "20年"]),
    # ── ② `payment_choices` **无效** ⇒ 缴费期**无法验证** ───────────────
    ("pc_empty_list", {"payment_choices": []}, []),
    ("pc_missing_field", {}, []),
    ("pc_blank_entries", {"payment_choices": ["  ", ""]}, []),
    ("pc_malformed_type_str", {"payment_choices": "10年"}, []),
    ("pc_malformed_type_dict", {"payment_choices": {"term": "10年"}}, []),
    ("pc_malformed_type_int", {"payment_choices": 10}, []),
    ("pc_null", {"payment_choices": None}, []),
    # ── ③ 兼容字段（`_LEGACY_PAYMENT_TERMS_FIELD`）──────────────────
    ("legacy_valid", {"payment_terms": ["10年", "20年"]}, ["10年", "20年"]),
    ("legacy_empty_list", {"payment_terms": []}, []),
    ("legacy_blank", {"payment_terms": ["  "]}, []),
    ("legacy_malformed", {"payment_terms": [1, 2]}, []),
    ("legacy_null", {"payment_terms": None}, []),
    # ── ④ 两个字段组合 ───────────────────────────────────────────────
    ("pc_empty_legacy_valid", {"payment_choices": [], "payment_terms": ["10年"]},
     ["10年"]),
    ("pc_valid_legacy_other", {"payment_choices": ["20年"],
                               "payment_terms": ["10年"]}, ["20年"]),
    ("both_invalid", {"payment_choices": [], "payment_terms": []}, []),
]


@pytest.mark.parametrize(
    "case_id,fields,expected",
    PARSE_MATRIX,
    ids=[c[0] for c in PARSE_MATRIX],
)
def test_group1_payment_term_parse_matrix(case_id, fields, expected):
    """组 1 · canonical 解析器：能验证 ⇒ **恰好**真实缴费期；不能验证 ⇒ **[]**"""
    product = dict(fields)
    got = PC._available_payment_terms(product)
    assert got == expected, (
        "组1[%s]：canonical 解析结果 %r != 期望 %r" % (case_id, got, expected))

    if not expected:
        # ⚠ 反向断言：缴费期**无法验证** ⇒ **绝不**返回 ["年交"]（不编造）
        assert got == [], "组1[%s]：无法验证时必须返回 []（实际 %r）" % (case_id, got)
        assert got != ["年交"], "组1[%s]：无法验证时**不得**返回 ['年交']" % (case_id,)
        assert "年交" not in got, "组1[%s]：无法验证时**不得**出现「年交」" % (case_id,)


@pytest.mark.parametrize(
    "case_id,fields,expected",
    PARSE_MATRIX,
    ids=[c[0] for c in PARSE_MATRIX],
)
def test_group1_unknown_support_is_not_confirmed_annual(case_id, fields, expected):
    """组 1 · 反向断言：「未知支持」≠「确认支持年交」

    官方 P1 remediation 原文：
      「… to distinguish unknown support from confirmed support.」
    """
    product = dict(fields)
    if expected == ["年交"]:
        assert PC._product_supports_payment_term(product, "年交") is True, (
            "组1[%s]：**已验证**的年交 schedule 必须判为支持" % (case_id,))
    else:
        assert PC._product_supports_payment_term(product, "年交") is False, (
            "组1[%s]：缴费期无法验证 ⇒ **不得**声称支持年交" % (case_id,))


def test_group1_explicit_unknown_vs_confirmed_annual():
    """组 1 · 显式对照：未知支持 ≠ 确认支持年交"""
    unknown = {"id": "U-1", "name": "缴费期未知产品", "type": "重疾险"}
    confirmed = {"id": "C-1", "name": "缴费期已验证产品", "type": "重疾险",
                 "payment_choices": ["年交"]}
    assert PC._available_payment_terms(unknown) == []
    assert PC._available_payment_terms(unknown) != ["年交"]
    assert PC._product_supports_payment_term(unknown, "年交") is False
    assert PC._available_payment_terms(confirmed) == ["年交"]
    assert PC._product_supports_payment_term(confirmed, "年交") is True


# ══════════════════════════════════════════════════════════════════════
# 组 2 · 默认路径（`payment_term=None`）→ **只出已验证的真实缴费期**
# ══════════════════════════════════════════════════════════════════════
DEFAULT_PATH_MATRIX = [
    ("multi_term", {"payment_choices": ["趸交", "10年", "20年"]},
     ["趸交", "10年", "20年"]),
    ("single_fixed", {"payment_choices": ["10年"]}, ["10年"]),
    ("lump_sum_only", {"payment_choices": ["趸交"]}, ["趸交"]),
    ("not_support_annual", {"payment_choices": ["3年", "5年"]}, ["3年", "5年"]),
    ("missing_schedule", {}, []),
    ("empty_schedule", {"payment_choices": []}, []),
    ("malformed_schedule", {"payment_choices": [123, None]}, []),
]


def _make_product(pid, **extra):
    p = {"id": pid, "name": "SDI4-R10 测试产品 %s" % pid, "company": "测试公司",
         "type": "重疾险", "premium_per_10k": 3000}
    p.update(extra)
    return p


def _install_pool(monkeypatch, products):
    """把产品池替换为受控的小样本（不触碰 references/products.json）。"""
    stats = {"total_products": len(products), "eligible_products": len(products),
             "discontinued_excluded": 0, "garbage_excluded": 0,
             "duplicate_excluded": 0, "include_discontinued": False}
    monkeypatch.setattr(PC, "load_products",
                        lambda **kw: [dict(p) for p in products])
    monkeypatch.setattr(PC, "load_product_stats", lambda **kw: dict(stats))


@pytest.mark.parametrize(
    "case_id,fields,expected_terms",
    DEFAULT_PATH_MATRIX,
    ids=[c[0] for c in DEFAULT_PATH_MATRIX],
)
def test_group2_default_path_returns_only_verified_terms(
        monkeypatch, case_id, fields, expected_terms):
    """组 2 · 默认路径：`premiums_by_term` 键集合 == **已验证**缴费期集合"""
    pid = "G2-%s" % case_id
    prod = _make_product(pid, **fields)
    _install_pool(monkeypatch, [prod])

    res = PC.calculate_all_premiums(35, "男", 500000)

    # 硬约束：payment_term=None ⇒ 不报错、不筛掉产品、`_meta.payment_term` 为 None
    assert "_meta" in res, "组2[%s]：必须有 _meta" % (case_id,)
    assert res["_meta"].get("payment_term") is None, (
        "组2[%s]：`_meta.payment_term` 必须为 None（实际 %r）"
        % (case_id, res["_meta"].get("payment_term")))
    assert pid in res, "组2[%s]：产品**不得**被整体筛掉" % (case_id,)

    row = res[pid]
    by_term = row.get("premiums_by_term")
    assert isinstance(by_term, dict), "组2[%s]：必须有 premiums_by_term" % (case_id,)
    assert set(by_term.keys()) == set(expected_terms), (
        "组2[%s]：默认路径的缴费期键集合 %r != 已验证集合 %r"
        % (case_id, sorted(by_term.keys()), sorted(expected_terms)))

    if not expected_terms:
        # 缴费期**无法验证** ⇒ 显式降级 + **不产出任何缴费期报价**
        assert row.get("payment_schedule_unavailable") is True, (
            "组2[%s]：必须标记 `payment_schedule_unavailable`" % (case_id,))
        assert row.get("payment_schedule_unavailable_reason"), (
            "组2[%s]：必须给出 `payment_schedule_unavailable_reason`" % (case_id,))
        assert not by_term, "组2[%s]：不得产出任何缴费期报价（实际 %r）" % (
            (case_id,), by_term)
        assert "年交" not in by_term, (
            "组2[%s]：**不得**凭空生成「年交」" % (case_id,))
        assert res["_meta"].get("payment_schedule_unavailable_count") == 1, (
            "组2[%s]：`_meta.payment_schedule_unavailable_count` 必须为 1（实际 %r）"
            % (case_id, res["_meta"].get("payment_schedule_unavailable_count")))
    else:
        assert row.get("payment_schedule_unavailable") is False, (
            "组2[%s]：已验证缴费期的产品**不得**标记为不可用" % (case_id,))
        assert res["_meta"].get("payment_schedule_unavailable_count") == 0, (
            "组2[%s]：`_meta.payment_schedule_unavailable_count` 必须为 0（实际 %r）"
            % (case_id, res["_meta"].get("payment_schedule_unavailable_count")))
        assert row.get("premium_unavailable") is False, (
            "组2[%s]：费率可用时不得标记 `premium_unavailable`" % (case_id,))
        # 逐缴费期核对报价 = `calculate_premium(..., term)` 直算值
        for term, actual in by_term.items():
            expected = PC.calculate_premium(prod, 35, "男", 500000, term)
            assert expected is not None, (
                "组2[%s]：费率可用却算出 None（term=%s）" % (case_id, term))
            assert abs(round(expected, 2) - actual) <= 0.01, (
                "组2[%s][%s]：报价 %r != 直算值 %r"
                % (case_id, term, actual, expected))


def test_group2_unverifiable_product_stays_in_results_with_meta_disclosure(monkeypatch):
    """组 2 · 缴费期不可验证的产品**仍留在结果里**（只是不给数字）"""
    p_ok = _make_product("G2-OK", payment_choices=["10年", "20年"])
    p_bad = _make_product("G2-BAD")
    _install_pool(monkeypatch, [p_ok, p_bad])

    res = PC.calculate_all_premiums(35, "男", 500000)

    assert "G2-OK" in res and "G2-BAD" in res, (
        "组2：缴费期不可验证的产品**不得**被整体筛掉（结果键 %r）"
        % (sorted(k for k in res if k != "_meta"),))
    assert res["G2-BAD"].get("payment_schedule_unavailable") is True
    assert not res["G2-BAD"].get("premiums_by_term"), (
        "组2：缴费期不可验证的产品**不得**产出任何缴费期报价")
    assert "年交" not in (res["G2-BAD"].get("premiums_by_term") or {}), (
        "组2：缴费期不可验证的产品**不得**凭空生成「年交」")
    assert res["_meta"].get("payment_schedule_unavailable_count") == 1
    disc = " ".join(res["_meta"].get("disclaimers") or [])
    assert "缴费期" in disc, "组2：`_meta.disclaimers` 必须披露缴费期口径"
    assert ("payment_choices" in disc or "无法验证" in disc), (
        "组2：`_meta.disclaimers` 必须披露缴费期来源 / 不可验证（实际 %r）" % (disc[:200],))


def test_group2_medical_and_accident_use_real_term_keys(monkeypatch):
    """组 2 · 医疗险 / 意外险：费率口径不变，但**结果键**用真实缴费期名"""
    prod = _make_product("G2-MED", type="医疗险", payment_choices=["趸交", "10年"])
    _install_pool(monkeypatch, [prod])

    res = PC.calculate_all_premiums(35, "男", 500000)
    by_term = res["G2-MED"].get("premiums_by_term") or {}
    assert set(by_term.keys()) == {"趸交", "10年"}, (
        "组2：医疗险的结果键必须是**真实缴费期**（实际 %r）" % (sorted(by_term),))
    annual = PC.calculate_premium(prod, 35, "男", 500000, "年交")
    for term, actual in by_term.items():
        assert abs(round(annual, 2) - actual) <= 0.01, (
            "组2：医疗险按年交费率口径计算（term=%s）" % (term,))


# ══════════════════════════════════════════════════════════════════════
# 组 3 · 显式指定缴费期 → 不支持者被排除；全部被排除 ⇒ `PaymentTermError`
# ══════════════════════════════════════════════════════════════════════
def test_group3_explicit_term_excludes_unsupported_and_unverifiable(monkeypatch):
    """组 3 · 不支持 / 无法验证 ⇒ 被排除并计入 `payment_term_filtered_out`"""
    p_ok = _make_product("G3-OK", payment_choices=["10年", "20年"])
    p_other = _make_product("G3-OTHER", payment_choices=["趸交"])
    p_bad = _make_product("G3-BAD")
    _install_pool(monkeypatch, [p_ok, p_other, p_bad])

    res = PC.calculate_all_premiums(35, "男", 500000, payment_term="10年")

    assert "G3-OK" in res, "组3：支持该缴费期的产品必须保留"
    assert "G3-OTHER" not in res, "组3：不支持该缴费期的产品必须被排除"
    assert "G3-BAD" not in res, "组3：缴费期**无法验证**的产品必须被排除"
    assert res["_meta"].get("payment_term_filtered_out") == 2, (
        "组3：`_meta.payment_term_filtered_out` 必须计入 2 款（实际 %r）"
        % (res["_meta"].get("payment_term_filtered_out"),))
    assert res["_meta"].get("payment_term") == "10年"
    assert res["G3-OK"].get("payment_term") == "10年"
    assert res["G3-OK"].get("annual_premium") is not None


def test_group3_all_excluded_raises_payment_term_error(monkeypatch):
    """组 3 · 全部被排除 ⇒ **显式报错** `PaymentTermError`（既有行为不许改）"""
    p_bad = _make_product("G3-ALL-BAD")
    _install_pool(monkeypatch, [p_bad])

    with pytest.raises(PC.PaymentTermError):
        PC.calculate_all_premiums(35, "男", 500000, payment_term="10年")


def test_group3_unverifiable_only_pool_raises_for_annual(monkeypatch):
    """组 3 · 缴费期不可验证的产品**不得**被当成「支持年交」"""
    p_bad = _make_product("G3-ANNUAL-BAD")
    _install_pool(monkeypatch, [p_bad])

    with pytest.raises(PC.PaymentTermError):
        PC.calculate_all_premiums(35, "男", 500000, payment_term="年交")


# ══════════════════════════════════════════════════════════════════════
# 组 4 · **结构级**断言（AST）→ 缴费期解析**全仓只有一处** canonical 实现
#   ⚠ 这是「本轮改架构、不补词表」的核心护栏：新增变体（缺字段 / 空 / 畸形）
#     只要有人**另写一套**解析逻辑，本组即失败。
# ══════════════════════════════════════════════════════════════════════
def _module_tree():
    path = os.path.join(THIS_DIR, "premium_calculator.py")
    with open(path, encoding="utf-8") as f:
        src = f.read()
    return src, ast.parse(src)


def _fn_node(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    return None


def test_group4_payment_term_parsing_has_single_canonical_implementation():
    """组 4 · 缴费期字段的读取**只允许**出现在 `_available_payment_terms` 内"""
    src, tree = _module_tree()
    fn = _fn_node(tree, "_available_payment_terms")
    assert fn is not None, "组4：必须有 `_available_payment_terms` canonical 解析器"
    inside = {id(n) for n in ast.walk(fn)}

    reads = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"):
            continue
        arg = node.args[0] if node.args else None
        if isinstance(arg, ast.Constant):
            key = arg.value
        elif isinstance(arg, ast.Name):
            key = arg.id
        else:
            continue
        if key in ("payment_choices", "_PAYMENT_CHOICES_FIELD",
                   "payment_terms", "_LEGACY_PAYMENT_TERMS_FIELD"):
            reads.append((key, id(node) in inside))

    assert reads, "组4：未找到任何缴费期字段读取点（解析逻辑被删？）"
    outside = [k for k, ok in reads if not ok]
    assert not outside, (
        "组4：缴费期字段读取**必须**只在 `_available_payment_terms` 内（越界 %r）"
        % (outside,))
    literal_legacy = [k for k, _ in reads if k == "payment_terms"]
    assert not literal_legacy, (
        "组4：源码里**不得**出现字面量 `.get(\"payment_terms\")`"
        "（必须用 `_LEGACY_PAYMENT_TERMS_FIELD` 常量间接引用）")


def test_group4_normalizer_only_called_by_canonical_parser():
    """组 4 · 归一化 helper 也**只允许**被 canonical 解析器调用"""
    _src, tree = _module_tree()
    fn = _fn_node(tree, "_available_payment_terms")
    assert fn is not None
    inside = {id(n) for n in ast.walk(fn)}
    calls = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "_normalize_payment_terms"):
            calls.append(id(node) in inside)
    assert calls, "组4：未找到 `_normalize_payment_terms` 调用点"
    assert all(calls), "组4：`_normalize_payment_terms` **只允许**被 canonical 解析器调用"


def test_group4_consumers_all_use_the_canonical_parser():
    """组 4 · 三个消费点（支持性判定 / 默认路径 / 对比表）**全部**走 canonical 解析器"""
    _src, tree = _module_tree()
    consumers = set()
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "_available_payment_terms"):
                consumers.add(fn.name)
                break
    for needed in ("_product_supports_payment_term", "calculate_all_premiums",
                   "compare_payment_terms"):
        assert needed in consumers, (
            "组4：`%s` 必须调用 canonical 解析器 `_available_payment_terms`"
            % (needed,))


def test_group4_default_payment_terms_constant_is_not_used_as_fallback():
    """组 4 · `_DEFAULT_PAYMENT_TERMS` **保留定义**但**不得**再被当兜底使用"""
    _src, tree = _module_tree()
    stores, loads = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "_DEFAULT_PAYMENT_TERMS":
            (stores if isinstance(node.ctx, ast.Store) else loads).append(node)
    assert stores, "组4：`_DEFAULT_PAYMENT_TERMS` 必须保留定义"
    assert not loads, (
        "组4：`_DEFAULT_PAYMENT_TERMS` **不得**再被引用"
        "（缴费期无法验证时不得用它兜底编造「年交」）")
