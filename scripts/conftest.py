#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pytest conftest —— 保险 skill 共享 fixture（db / products / meta / pd / pc / san）

🆕 2026-12-06：随「保险 skill 测试体系失效修复」新增。

⚠ **为什么必须有这个文件（事故背景）**：
  2026-12-06 体检发现产品库**连续 5 天**存在一个静默缺陷
  （`payment_choices` 被 catalog 索引化 → 保费模块对 2616/2616 产品判定
  「缴费期无法验证」），而 skill 自带测试**一个都没拦住**。三层根因之一就是：

    「整个 `skills/` 树下找不到任何 `conftest.py`」

  → 依赖 `db` / `meta` / `pd` / `pc` / `san` fixture 的 **24 个用例直接 ERROR**
    （`fixture 'db' not found`），
  → 而这些恰恰是**唯一会真正读 `references/products.json`** 的用例
    ⇒ 「真实数据回归」在 pytest 里**从来没被执行过**。

  本文件把这些 fixture 补齐，并做两件关键的事：

  ① **路径相对 skill 根目录解析**（`scripts/` 的上一级），
     **不写死绝对路径** → 两个 skill（ai-insurance-advisor / insurance-advisor-china）
     目录结构完全相同，本文件可**逐字复用**；
  ② **产品库缺失 / 损坏 / 结构异常时 `fail`（fail-closed，绝不 `skip`）**，
     并给出可读原因
     —— 依据 2026-12-06 事故：产品库缺失时若 `skip`，「真实数据回归」会**静默失效**
       （连续 5 天静默放过一个真实数据缺陷）⇒ 缺库 = 回归失败，必须显红。
     —— ⚠ 本条与 `db` fixture 的实际行为**逐字一致**（文档即行为，不得漂移）。

用法：
    cd skills/<skill>/scripts && python3 -m pytest -q
"""

import json
import os
import sys

import pytest

# ---------------------------------------------------------------------------
# 路径解析：**相对本文件**（scripts/conftest.py → scripts/ → <skill 根>/）
# ⚠ 不写死绝对路径：两个 skill 共用同一份本文件。
# ---------------------------------------------------------------------------
SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(SCRIPTS_DIR)
PRODUCTS_JSON = os.path.join(SKILL_DIR, "references", "products.json")
SKILL_MD = os.path.join(SKILL_DIR, "SKILL.md")
SKILL_NAME = os.path.basename(SKILL_DIR)

# 让 `import plan_designer` / `import premium_calculator` 在任何调用方式下都可用
# （pytest 的 rootdir 推断、`python3 -m pytest`、直接 `pytest` 三种入口都覆盖）。
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)


# ---------------------------------------------------------------------------
# 真实产品库
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def skill_dir():
    """skill 根目录（<skill>/）。"""
    return SKILL_DIR


@pytest.fixture(scope="session")
def products_json_path():
    """真实产品库路径：<skill>/references/products.json。"""
    return PRODUCTS_JSON


@pytest.fixture(scope="session")
def db():
    """正式测试必须加载真实产品库；文件缺失、损坏或结构异常均视为失败。"""
    if not os.path.exists(PRODUCTS_JSON):
        pytest.fail(
            "产品库不存在：%s（skill=%s）" % (PRODUCTS_JSON, SKILL_NAME),
            pytrace=False,
        )
    try:
        with open(PRODUCTS_JSON, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (ValueError, OSError) as exc:
        pytest.fail(
            "产品库无法解析：%s —— %s（skill=%s）"
            % (PRODUCTS_JSON, exc, SKILL_NAME),
            pytrace=False,
        )
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("_meta"), dict)
        or not isinstance(data.get("products"), list)
    ):
        pytest.fail(
            "产品库结构异常（必须包含对象 _meta 和数组 products）：%s"
            % PRODUCTS_JSON,
            pytrace=False,
        )
    return data

@pytest.fixture(scope="session")
def products(db):
    """`products.json` 里的产品列表（`db["products"]`）。"""
    return db.get("products") or []


@pytest.fixture(scope="session")
def meta(db):
    """`products.json` 的 `_meta` 段（400 电话红线 / 优先推荐依据都在这里）。"""
    return db.get("_meta") or {}


# ---------------------------------------------------------------------------
# 被测模块（按 skill 各自的 scripts/ 解析，两个 skill 各用自己的实现）
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def pd():
    """`plan_designer` 模块（方案设计）。"""
    import plan_designer
    return plan_designer


@pytest.fixture(scope="session")
def PD():
    """`plan_designer` 模块（大写别名 —— 部分用例沿用 `PD` 形参名）。"""
    import plan_designer
    return plan_designer


@pytest.fixture(scope="session")
def pc():
    """`premium_calculator` 模块（保费计算 / 缴费期解析）。"""
    import premium_calculator
    return premium_calculator


@pytest.fixture(scope="session")
def san():
    """`sanitize_products_json` 模块（产品库清洗脚本）。"""
    import sanitize_products_json
    return sanitize_products_json
