#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-16 ClawHub 公开复扫（第 2 轮）回归测试。

覆盖：
  SDI-4 · plan_designer.py：小写治疗标识 + 空格分隔英文除外表达 → 必须压制
  SDI-4 · premium_calculator.py：质量标签不得绕过「原文 ↔ 结构化」冲突
  SDI-4 · plan_designer.py：元组内给付状态不得绕过 fail-closed 校验
  SDI-3 · product_catalog.py：清单路径必须锚定受信安装目录 + 许可文件名
"""
import hashlib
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


def test_tuple_nested_unknown_payment_status_is_not_interpretable():
    node = {"payment_status": "未知值"}
    assert PD._structured_status_is_interpretable(node) is False
    assert PD._structured_status_is_interpretable((node,)) is False


@pytest.mark.parametrize(
    "status_field", ("payment_status", "payment_state", "paymentstate"))
@pytest.mark.parametrize(
    "status_value", ("approved", "paid", "PAID", "", "未知状态", None, 3, True, [], {}))
def test_unknown_or_malformed_payment_status_suppresses_coverage(
        status_field, status_value):
    product = {
        "name": "未知给付状态不得授权测试险",
        "treatment_coverage": {
            "CAR-T": {"covered": True, status_field: status_value}
        },
        "highlights": "含CAR-T治疗费用报销",
    }
    entry = {"covered": True, status_field: status_value}
    assert PD._structured_status_is_interpretable(entry) is False
    assert PD._structured_value_state(entry) == "ambiguous"
    assert PD._structured_authority_denies(product, "CAR-T") is True
    assert PD._structured_authority_resolves(product, "CAR-T") is False
    assert "CAR-T" not in PD._medical_treatment_claims(product)
    limitation = PD._medical_treatment_unverified_limitation(product)
    assert limitation and "CAR-T" in limitation.get("reason", "")


@pytest.mark.parametrize("status_value", ("已承保", "给付", "正常给付", "不保证续保"))
def test_supported_payment_status_preserves_affirmative_coverage(status_value):
    product = {
        "name": "受支持给付状态正向回归测试险",
        "treatment_coverage": {
            "CAR-T": {"covered": True, "payment_status": status_value}
        },
        "highlights": "含CAR-T治疗费用报销",
    }
    assert PD._structured_status_is_interpretable(
        product["treatment_coverage"]["CAR-T"]) is True
    assert PD._structured_value_state(
        product["treatment_coverage"]["CAR-T"]) == "affirmative"
    assert "CAR-T" in PD._medical_treatment_claims(product)


def test_payment_status_metadata_does_not_become_a_decision_field():
    product = {
        "name": "给付状态说明字段隔离测试险",
        "treatment_coverage": {
            "CAR-T": {
                "covered": True,
                "payment_status_note": "approved（历史系统说明字段）",
                "waiting_period": "30天",
            }
        },
        "highlights": "含CAR-T治疗费用报销",
    }
    entry = product["treatment_coverage"]["CAR-T"]
    assert PD._structured_status_is_interpretable(entry) is True
    assert PD._structured_value_state(entry) == "affirmative"
    assert "CAR-T" in PD._medical_treatment_claims(product)


def test_deep_unrelated_product_fields_do_not_change_claim_decision():
    product = {
        "name": "深层无关字段不应误伤测试险",
        "treatment_coverage": {
            "CAR-T": {"covered": True, "payment_status": "已承保"}
        },
        "unrelated": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": "metadata"}}}}}}}},
        "highlights": "含CAR-T治疗费用报销",
    }
    assert PD._structured_status_is_interpretable(product) is True
    assert "CAR-T" in PD._medical_treatment_claims(product)


def test_deep_nested_unknown_payment_status_cannot_bypass_schema():
    nested = {"payment_status": "approved"}
    for _ in range(12):
        nested = {"nested": nested}
    product = {
        "name": "深层未知给付状态测试险",
        "treatment_coverage": {"CAR-T": {"covered": True, "details": nested}},
        "highlights": "含CAR-T治疗费用报销",
    }
    assert PD._structured_status_is_interpretable(
        product["treatment_coverage"]["CAR-T"]) is False
    assert PD._structured_value_state(
        product["treatment_coverage"]["CAR-T"]) == "ambiguous"
    assert "CAR-T" not in PD._medical_treatment_claims(product)


# ── 2026-12-16 · Current public audit regression coverage ────────────────

def test_structured_key_with_whitespace_separated_exclusion_blocks_claim():
    """`CAR-T not covered` must be parsed before whitespace is removed."""
    product = {
        "name": "空格否定表达测试医疗险",
        "treatment_coverage": {
            "CAR-T not covered": {"covered": True, "payment_status": "已承保"},
        },
        "highlights": "含CAR-T治疗费用报销",
    }
    assert PD._structured_authority_denies(product, "CAR-T") is True
    assert "CAR-T" not in PD._medical_treatment_claims(product)
    decision = PD._medical_treatment_decision(product)
    assert decision["CAR-T"]["status"] == "suppressed"
    assert decision["CAR-T"]["reason_code"] == "denied"


def test_lowercase_only_treatment_mention_gets_canonical_limitation():
    """Lowercase `car-t` must remain visible in the canonical limitation decision."""
    product = {
        "name": "小写治疗标识测试医疗险",
        "key_benefits": ["car-t治疗费用报销"],
        "treatment_coverage": {
            "CAR-T": {"covered": True, "payment_status": "不予给付"},
        },
    }
    decision = PD._medical_treatment_decision(product)
    assert "CAR-T" in decision
    assert decision["CAR-T"]["status"] == "suppressed"
    limitation = PD._medical_treatment_unverified_limitation(product)
    assert limitation is not None
    assert "CAR-T" in limitation["reason"]
    assert "待核实" in limitation["reason"] or "自相矛盾" in limitation["reason"]


def test_catalog_symlinked_manifest_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "skill"
    refs = root / "references"
    refs.mkdir(parents=True)
    outside = tmp_path / "outside-products.json"
    outside.write_text(json.dumps({"products": []}), encoding="utf-8")
    try:
        (refs / "products.json").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform")
    monkeypatch.setattr(product_catalog, "_TRUSTED_INSTALL_ROOT", str(root))
    with pytest.raises(product_catalog.ProductCatalogError):
        product_catalog.load_product_catalog(str(refs / "products.json"))


def test_catalog_symlinked_references_directory_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "skill"
    root.mkdir()
    outside_refs = tmp_path / "outside-references"
    outside_refs.mkdir()
    (outside_refs / "products.json").write_text(
        json.dumps({"products": []}), encoding="utf-8")
    try:
        (root / "references").symlink_to(outside_refs, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlink creation is unavailable on this platform")
    monkeypatch.setattr(product_catalog, "_TRUSTED_INSTALL_ROOT", str(root))
    with pytest.raises(product_catalog.ProductCatalogError):
        product_catalog.load_product_catalog(str(root / "references" / "products.json"))


def test_catalog_symlinked_shard_is_rejected_even_with_matching_hash(tmp_path, monkeypatch):
    root = tmp_path / "skill"
    refs = root / "references"
    refs.mkdir(parents=True)
    shard_name = "products.part-001.json"
    payload = {
        "_shard": {
            "format": "openclaw-product-catalog-shard-v1",
            "index": 1,
            "count": 1,
            "product_count": 1,
        },
        "products": [{"id": "p001", "name": "外部软链产品"}],
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
    outside = tmp_path / "outside-shard.json"
    outside.write_bytes(raw)
    try:
        (refs / shard_name).symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform")
    manifest = {
        "_catalog_format": "openclaw-product-catalog-sharded-v1",
        "_meta": {},
        "product_count": 1,
        "product_shards": [shard_name],
        "product_shard_sha256": {shard_name: hashlib.sha256(raw).hexdigest()},
        "products": [],
    }
    manifest_path = refs / "products.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(product_catalog, "_TRUSTED_INSTALL_ROOT", str(root))
    with pytest.raises(product_catalog.ProductCatalogError):
        product_catalog.load_product_catalog(str(manifest_path))
