#!/usr/bin/env python3
"""Lossless product catalog shard loader regression tests."""
import json
import os
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import product_catalog
import premium_calculator
import plan_designer


def _split_text(value, size=120):
    chunks, current, used = [], [], 0
    for char in value:
        n = len(char.encode("utf-8"))
        if current and used + n > size:
            chunks.append("".join(current))
            current, used = [], 0
        current.append(char)
        used += n
    if current or not chunks:
        chunks.append("".join(current))
    return chunks


def _encode(value):
    if isinstance(value, str) and len(value.encode("utf-8")) > 120:
        return {"__openclaw_product_text_chunks_v1__": _split_text(value)}
    if isinstance(value, dict):
        return {k: _encode(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_encode(v) for v in value]
    return value


def _write_sharded_catalog(root, source_data):
    refs = root / "references"
    refs.mkdir(parents=True, exist_ok=True)
    shards = []
    products = source_data["products"]
    buckets = [[] for _ in range(8)]
    for index, product in enumerate(products):
        buckets[index % 8].append(_encode(product))
    for index, bucket in enumerate(buckets, 1):
        name = f"products.part-{index:03d}.json"
        shard = {
            "_shard": {
                "format": "openclaw-product-catalog-shard-v1",
                "index": index,
                "count": 8,
                "product_count": len(bucket),
            },
            "products": bucket,
        }
        (refs / name).write_text(json.dumps(shard, ensure_ascii=False, indent=1), encoding="utf-8")
        shards.append(name)
    manifest = {
        "_catalog_format": "openclaw-product-catalog-sharded-v1",
        "_meta": source_data.get("_meta", {}),
        "product_count": len(products),
        "product_shards": shards,
        "products": [],
    }
    (refs / "products.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    return refs / "products.json"


def test_legacy_catalog_contract_is_unchanged(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    source = {"_meta": {"version": "1.0"}, "products": [{"id": "A", "name": "传统产品"}]}
    refs = tmp_path / "references"
    refs.mkdir(parents=True, exist_ok=True)
    path = refs / "products.json"
    path.write_text(json.dumps(source, ensure_ascii=False), encoding="utf-8")
    assert product_catalog.load_product_catalog(path) == source


def test_sharded_catalog_round_trips_all_fields_and_nested_long_text(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    long_text = "治疗责任与产品说明：CAR-T 保障需按合同约定核实。" * 90
    source = {
        "_meta": {"insurance_priority_basis": {"priority_company": {
            "name": "安盛天平保险销售有限公司", "phone": "400-860-0058",
        }}},
        "products": [
            {
                "id": "P-001",
                "name": "示例医疗险",
                "enriched_sources": [{"value": long_text, "url": "https://example.invalid"}],
                "nested": {"items": ["短文本", long_text]},
                "flag": True,
                "amount": 123.45,
                "nothing": None,
            },
            {"id": "P-002", "name": "停售产品", "is_active": False, "legacy_field": "必须保留"},
        ],
    }
    manifest = _write_sharded_catalog(tmp_path, source)
    restored = product_catalog.load_product_catalog(manifest)
    assert restored == source
    assert restored["products"][0]["enriched_sources"][0]["value"] == long_text
    assert restored["_meta"]["insurance_priority_basis"]["priority_company"]["phone"] == "400-860-0058"


def test_runtime_loaders_keep_legacy_and_sharded_filter_results_identical(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    source = {
        "_meta": {"last_refreshed_at": "2026-12-09"},
        "products": [
            {"id": "A", "name": "在售医疗险", "type": "医疗险", "is_active": True,
             "validity_status": "在售老品", "delisting_time": "仍在售",
             "premium_per_10k": 12, "payment_choices": ["年交"]},
            {"id": "B", "name": "停售医疗险", "type": "医疗险", "is_active": False,
             "validity_status": "已停售", "delisting_time": "已停售",
             "premium_per_10k": 10, "payment_choices": ["年交"]},
            {"id": "C", "name": "重复医疗险", "type": "医疗险", "is_active": True,
             "validity_status": "在售老品", "delisting_time": "仍在售",
             "is_duplicate": True, "premium_per_10k": 9, "payment_choices": ["年交"]},
        ],
    }
    refs = tmp_path / "references"
    refs.mkdir()
    legacy_path = refs / "products.json"
    legacy_path.write_text(json.dumps(source, ensure_ascii=False), encoding="utf-8")
    fake_script = tmp_path / "scripts" / "premium_calculator.py"
    fake_script.parent.mkdir()
    monkeypatch.setattr(premium_calculator, "__file__", str(fake_script))
    monkeypatch.setattr(plan_designer, "__file__", str(tmp_path / "scripts" / "plan_designer.py"))

    legacy_products = premium_calculator.load_products()
    legacy_all = premium_calculator.load_products(filter_garbage=False, include_discontinued=True)
    legacy_stats = premium_calculator.load_product_stats(include_discontinued=True)
    legacy_designer = plan_designer.load_products(include_discontinued=True)

    _write_sharded_catalog(tmp_path, source)
    sharded_products = premium_calculator.load_products()
    sharded_all = premium_calculator.load_products(filter_garbage=False, include_discontinued=True)
    sharded_stats = premium_calculator.load_product_stats(include_discontinued=True)
    sharded_designer = plan_designer.load_products(include_discontinued=True)

    assert sharded_products == legacy_products
    assert sharded_all == legacy_all
    assert sharded_stats == legacy_stats
    assert sharded_designer == legacy_designer
    assert len(sharded_all) == 2
    assert [p["id"] for p in sharded_products] == ["A"]


def test_missing_or_malformed_shard_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    source = {"_meta": {}, "products": [{"id": "A", "name": "产品"}]}
    manifest = _write_sharded_catalog(tmp_path, source)
    shard = tmp_path / "references" / "products.part-001.json"
    shard.unlink()
    with pytest.raises(FileNotFoundError):
        product_catalog.load_product_catalog(manifest)


def test_manifest_rejects_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    manifest = {
        "_catalog_format": "openclaw-product-catalog-sharded-v1",
        "_meta": {},
        "product_count": 0,
        "product_shards": ["../outside.json"],
        "products": [],
    }
    refs = tmp_path / "references"
    refs.mkdir(parents=True, exist_ok=True)
    path = refs / "products.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(product_catalog.ProductCatalogError):
        product_catalog.load_product_catalog(path)


def test_manifest_rejects_product_count_mismatch(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    source = {"_meta": {}, "products": [{"id": "A", "name": "产品"}]}
    manifest = _write_sharded_catalog(tmp_path, source)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["product_count"] = 99
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(product_catalog.ProductCatalogError, match="产品数量不一致"):
        product_catalog.load_product_catalog(manifest)
