#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-16 ClawHub 公开复扫（第 2 轮）回归测试。

覆盖：
  SDI-4 · plan_designer.py：小写治疗标识 + 空格分隔英文除外表达 → 必须压制
  SDI-4 · premium_calculator.py：质量标签不得绕过「原文 ↔ 结构化」冲突
  SDI-4 · plan_designer.py：元组内给付状态不得绕过 fail-closed 校验
  SDI-3 · product_catalog.py：清单路径必须锚定受信安装目录 + 许可文件名
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402
import premium_calculator as PC  # noqa: E402
import product_catalog  # noqa: E402


def _lowercase_exclusion_product():
    return {
        "name": "测试医疗险",
        "treatment_coverage": {"CAR-T": {"covered": True, "payment_status": "已承保"}},
        "highlights": "含CAR-T治疗费用报销",
        "notes": "car-t not covered under this policy",
    }


def test_lowercase_identifier_with_spaced_english_exclusion_is_suppressed():
    product = _lowercase_exclusion_product()
    claims = PD._medical_treatment_claims(product)
    assert not any("CAR-T" in claim for claim in claims), (
        "小写标识 + 空格分隔英文除外表达未生效，仍宣称 CAR-T：%r" % (claims,))
    decision_fn = getattr(PD, "_medical_treatment_decision", None)
    if decision_fn is not None:
        decision = decision_fn(product)
        assert decision["CAR-T"]["status"] != "allowed", (
            "决定仍判为可宣称：%r" % (decision.get("CAR-T"),))


def test_quality_label_cannot_bypass_raw_period_conflict():
    product = {
        "coverage_period": "保至70周岁",
        "coverage_period_parse_quality": "parsed",
        "coverage_period_duration_unit": "year",
        "coverage_period_duration_value": 20,
    }
    status, years = PC._verified_coverage_duration(product, age=30)
    assert status == "unverifiable" and years is None, (
        "质量标签绕过了原文与结构化期限的冲突：%r" % ((status, years),))


def test_quality_label_still_verifies_when_raw_text_absent():
    product = {
        "coverage_period_parse_quality": "parsed",
        "coverage_period_duration_unit": "year",
        "coverage_period_duration_value": 20,
    }
    status, years = PC._verified_coverage_duration(product, age=30)
    assert status == "years" and years == 20, (
        "无原文时质量标签兜底失效：%r" % ((status, years),))


def test_catalog_outside_trusted_install_root_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(product_catalog, "_TRUSTED_INSTALL_ROOT", str(tmp_path / "skill"))
    outside = tmp_path / "products.json"
    outside.write_text(json.dumps({"products": []}), encoding="utf-8")
    with pytest.raises(product_catalog.ProductCatalogError):
        product_catalog.load_product_catalog(str(outside))


def test_catalog_filename_outside_allowlist_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(product_catalog, "_TRUSTED_INSTALL_ROOT", str(tmp_path))
    bad = tmp_path / "evil.json"
    bad.write_text(json.dumps({"products": []}), encoding="utf-8")
    with pytest.raises(product_catalog.ProductCatalogError):
        product_catalog.load_product_catalog(str(bad))


def test_catalog_inside_trusted_root_with_allowed_name_loads(tmp_path, monkeypatch):
    monkeypatch.setattr(product_catalog, "_TRUSTED_INSTALL_ROOT", str(tmp_path))
    # ⚠ 2026-12-16 SDI-3 第 2 轮策略：清单必须**等于**受信引用目录下的
    #   references/products.json（不再接受受信安装目录内的任意同名文件）。
    refs = tmp_path / "references"
    refs.mkdir(parents=True, exist_ok=True)
    good = refs / "products.json"
    good.write_text(json.dumps({"products": [{"name": "x"}]}), encoding="utf-8")
    data = product_catalog.load_product_catalog(str(good))
    assert data["products"] == [{"name": "x"}]


def test_catalog_with_allowed_name_in_undeclared_dir_is_rejected(tmp_path, monkeypatch):
    """同名 products.json 但位于**未声明目录** ⇒ 必须拒绝（官方 SDI-3 + TP4）。"""
    monkeypatch.setattr(product_catalog, "_TRUSTED_INSTALL_ROOT", str(tmp_path))
    elsewhere = tmp_path / "data"
    elsewhere.mkdir(parents=True, exist_ok=True)
    stray = elsewhere / "products.json"
    stray.write_text(json.dumps({"products": [{"name": "x"}]}), encoding="utf-8")
    with pytest.raises(product_catalog.ProductCatalogError):
        product_catalog.load_product_catalog(str(stray))


@pytest.mark.skipif(
    not hasattr(PD, "_structured_status_is_interpretable"),
    reason="该库无结构化给付状态可解释性校验",
)
def test_tuple_nested_unknown_payment_status_is_not_interpretable():
    node = {"payment_status": "未知值"}
    assert PD._structured_status_is_interpretable(node) is False
    assert PD._structured_status_is_interpretable((node,)) is False
