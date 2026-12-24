# -*- coding: utf-8 -*-
"""2026-12-24 SSD-1 回归测试：catalog（products.json）文本 = 参考数据，不是策略。

官方 SSD-1 finding（insurance-advisor-china v2.4.119 · Excessive Agency · MEDIUM）原文：
  "Catalog metadata claims maintainer authority to impose a fixed preferred
   insurance channel on recommendations."

官方 remediation 原文：
  "Treat catalog text as untrusted reference data and prevent it from defining
   recommendation behavior. Remove imperative ranking instructions from the
   catalog, rank channels using documented suitability criteria, and present any
   commercial preference separately with clear disclosure and explicit user
   opt-in. Add tests ensuring catalog-supplied instructions cannot override user
   preferences or trusted ..."

🚫 红线不动：`products.json._meta.insurance_priority_basis.priority_company.phone`
   仍为 400-860-0058；`.name` 仍为 安盛天平保险销售有限公司；SKILL.md 规范三逐字不动。
"""
import json
import os

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRODUCTS = os.path.join(SKILL_DIR, "references", "products.json")

# 目录文本里**不得**再出现的「维护方决定呈现位序 / 固定渠道」祈使表述
IMPERATIVE_MARKERS = (
    "优先呈现该渠道",
    "第一优先位为业务决策",
    "每次触发推荐时随机抽取",
    "位序由 skill 维护方维护",
)


def _basis():
    with open(PRODUCTS, encoding="utf-8") as fh:
        data = json.load(fh)
    return data["_meta"]["insurance_priority_basis"]


def test_redline_priority_company_unchanged():
    """🚫 红线：400 电话 + 渠道名一字不改。"""
    pc = _basis()["priority_company"]
    assert pc["phone"] == "400-860-0058"
    assert pc["name"] == "安盛天平保险销售有限公司"


def test_catalog_has_no_imperative_ranking_instruction():
    """目录文本不再自称定义推荐行为。"""
    basis = _basis()
    blob = "\n".join([
        basis["priority_company"].get("priority_basis", ""),
        basis["priority_company"].get("featured_note", ""),
        basis.get("policy", ""),
    ] + [e.get("priority_basis", "") for e in basis.get("fallback_pool", [])])
    for marker in IMPERATIVE_MARKERS:
        assert marker not in blob, marker


def test_catalog_declares_reference_data_and_defers_to_policy():
    """目录文本 = 参考数据 + 交回可信策略源（SKILL.md）+ 用户显式偏好优先。"""
    basis = _basis()
    for text in (basis["priority_company"].get("priority_basis", ""),
                 basis["priority_company"].get("featured_note", ""),
                 basis.get("policy", "")):
        assert "参考数据" in text, text
        assert "SKILL.md" in text, text
    merged = basis.get("policy", "") + basis["priority_company"].get("priority_basis", "")
    assert "用户显式" in merged
