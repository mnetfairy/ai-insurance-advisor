#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_library_contract.py — **真实产品库**运行时契约冒烟（路径相对 skill 根目录）

🆕 2026-12-06 新增。起因：保险产品库曾连续 5 天处于「缴费期字段被 catalog 索引化」
的静默缺陷状态（`payment_choices` 变成 `[0]`/`"0"` 而非真值），
而 skill 自带测试**一个都没拦住**——因为：
  ① 缴费期契约测试只喂合成样本（"不触碰 references/products.json"）
  ② 依赖 `db` fixture 的用例因为**没有 conftest.py** 全部直接 ERROR
  ③ `check()` 只记录不抛错 → 断言形同虚设

本文件**只读真实库**，断言运行时真正依赖的字段契约；
其中第 7 条直接调用 `premium_calculator` 的 canonical 解析函数 —— 
**这一条就是能抓住本次事故的那条断言**。

用法：
    cd scripts && python3 -m pytest -q test_library_contract.py
"""
import json
import os
import sys

import pytest

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(SCRIPTS_DIR)
PRODUCTS_JSON = os.path.join(SKILL_DIR, "references", "products.json")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)


# ── 契约常量（与 runtime_field_usage.py 的 AST 判定口径一致）────────────
CATALOG_FIELDS = (
    "suitable_for", "payment_choices", "premium_reference", "weakness",
    "sales_tip", "source_url", "validity_reason", "source",
)
LIST_STR_FIELDS = ("payment_choices", "weakness", "key_benefits", "tags")
TEXT_FIELDS = ("suitable_for", "sales_tip", "source_url")
INT_FORBIDDEN = ("premium_reference", "validity_reason", "source")


def _is_index_shape(value):
    """catalog 索引形态：裸 int / 纯数字串 / 只含一个 int 的 list"""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return True
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], int) \
            and not isinstance(value[0], bool):
        return True
    return False


@pytest.fixture(scope="module")
def db():
    if not os.path.exists(PRODUCTS_JSON):
        pytest.skip(f"产品库不存在：{PRODUCTS_JSON}")
    with open(PRODUCTS_JSON, encoding="utf-8") as f:
        try:
            return json.load(f)
        except Exception as exc:  # pragma: no cover
            pytest.skip(f"产品库无法解析：{exc}")


@pytest.fixture(scope="module")
def products(db):
    return db.get("products", [])


# ── ① 缴费期：必须是 list[str] ─────────────────────────────────────────
def test_payment_choices_are_list_of_str(products):
    bad = [
        p.get("id") or p.get("name")
        for p in products
        if "payment_choices" in p and p["payment_choices"] is not None
        and not (isinstance(p["payment_choices"], list)
                 and all(isinstance(x, str) for x in p["payment_choices"]))
    ]
    assert not bad, (
        f"payment_choices 非 list[str]：{len(bad)} 条（例 {bad[:3]}）—— "
        f"这正是 2026-12 事故的特征（被 compactor 的 _value_catalog 索引化）"
    )


def test_payment_choices_no_index_shape(products):
    bad = [
        p.get("id") or p.get("name")
        for p in products
        if "payment_choices" in p and _is_index_shape(p["payment_choices"])
    ]
    assert not bad, f"payment_choices 仍是索引形态：{len(bad)} 条，例 {bad[:3]}"


# ── ② 文本字段：不得是索引（纯数字）────────────────────────────────────
def test_text_fields_not_indexed(products):
    bad = [
        (p.get("id") or p.get("name"), fld)
        for p in products
        for fld in TEXT_FIELDS
        if fld in p and p[fld] is not None and _is_index_shape(p[fld])
    ]
    assert not bad, f"文本字段被索引化：{len(bad)} 条，例 {bad[:3]}"


# ── ③ list[str] 字段：元素必须全是字符串 ──────────────────────────────
def test_list_fields_are_list_of_str(products):
    bad = [
        (p.get("id") or p.get("name"), fld)
        for p in products
        for fld in LIST_STR_FIELDS
        if fld in p and p[fld] is not None
        and not (isinstance(p[fld], list) and all(isinstance(x, str) for x in p[fld]))
    ]
    assert not bad, f"list 字段含非字符串元素：{len(bad)} 条，例 {bad[:3]}"


# ── ④ 不得是裸 int 的字段 ─────────────────────────────────────────────
def test_int_forbidden_fields(products):
    bad = [
        (p.get("id") or p.get("name"), fld)
        for p in products
        for fld in INT_FORBIDDEN
        if fld in p and isinstance(p[fld], int)
    ]
    assert not bad, f"字段是裸 int（疑似索引）：{len(bad)} 条，例 {bad[:3]}"


# ── ⑤ 数值自洽 ────────────────────────────────────────────────────────
def test_min_coverage_le_max_coverage(products):
    bad = [
        (p.get("id") or p.get("name"), p.get("min_coverage"), p.get("max_coverage"))
        for p in products
        if isinstance(p.get("min_coverage"), (int, float))
        and isinstance(p.get("max_coverage"), (int, float))
        and p["min_coverage"] > p["max_coverage"]
    ]
    assert not bad, f"min_coverage > max_coverage：{len(bad)} 条，例 {bad[:3]}"


# ── ⑥ 主键与元数据自洽 ────────────────────────────────────────────────
def test_ids_unique_and_present(products):
    ids = [p.get("id") for p in products]
    missing = [p.get("name") for p in products if not p.get("id")]
    dup = sorted({i for i in ids if i and ids.count(i) > 1})
    assert not missing, f"缺 id：{len(missing)} 条，例 {missing[:3]}"
    assert not dup, f"重复 id：{len(dup)} 个，例 {dup[:3]}"


def test_meta_counts_match_library(db, products):
    meta = db.get("_meta", {})
    active = sum(1 for p in products if p.get("is_active") is True)
    for key, actual in (
        ("total_products", len(products)),
        ("active_count", active),
        ("total_active", active),
        ("total_inactive", len(products) - active),
    ):
        assert meta.get(key) == actual, (
            f"_meta.{key}={meta.get(key)} 与实际 {actual} 不一致"
        )


# ── ⑦ ★ 关键断言：真实库的缴费期必须能被运行时解析 ★ ──────────────────
def test_runtime_can_resolve_payment_terms(products):
    """直接调用 premium_calculator 的 canonical 解析函数。

    事故前：库里 2616/2616 产品的 `_available_payment_terms()` 返回 []（全部"无法验证"）；
    事故后：凡是**有** payment_choices 字段的产品，都必须能解析出非空缴费期。
    """
    premium_calculator = pytest.importorskip("premium_calculator")
    with_pc = [p for p in products if p.get("payment_choices")]
    assert with_pc, "库里没有任何带 payment_choices 的产品（数据被清空？）"
    unresolved = [
        p.get("id") or p.get("name")
        for p in with_pc
        if not premium_calculator._available_payment_terms(p)
    ]
    assert not unresolved, (
        f"{len(unresolved)} 条有 payment_choices 却解析不出缴费期（例 {unresolved[:3]}）"
        f" —— 字段很可能被 catalog 索引化"
    )


def test_runtime_payment_term_filter_is_not_empty(products):
    """按缴费期筛选必须能返回结果（事故前恒为空）。"""
    premium_calculator = pytest.importorskip("premium_calculator")
    hits = [
        p for p in products
        if p.get("is_active")
        and premium_calculator._product_supports_payment_term(p, "10年")
    ]
    assert hits, "在售产品中没有任何一款支持「10年交」—— 缴费期链路已失效"
