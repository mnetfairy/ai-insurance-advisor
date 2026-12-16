#!/usr/bin/env python3
"""分片数量由清单驱动的回归测试（2026-12-14 SDI-4 · AE1 架构整改）。

背景：旧 loader 把 8 个分片名硬编码，发布侧一旦改分片粒度，运行时直接拒绝加载
（坏包）。现改为「清单驱动 + canonical 连续序列校验」，本测试锁定该契约。
"""
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from product_catalog import ProductCatalogError, load_product_catalog  # noqa: E402


def _build(tmp_path, shard_count, names=None):
    # ⚠ 2026-12-16 SDI-3 第 2 轮策略：分片与清单位于受信引用目录 references/ 下。
    refs = tmp_path / "references"
    refs.mkdir(parents=True, exist_ok=True)
    names = names or ["products.part-%03d.json" % index for index in range(1, shard_count + 1)]
    hashes = {}
    for index, name in enumerate(names, 1):
        payload = {
            "_shard": {
                "format": "openclaw-product-catalog-shard-v1",
                "index": index,
                "count": len(names),
                "product_count": 1,
            },
            "products": [{"id": "p%d" % (index - 1), "name": "产品%d" % (index - 1)}],
        }
        raw = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
        (refs / name.replace("/", "_")).write_bytes(raw)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    manifest = {
        "_catalog_format": "openclaw-product-catalog-sharded-v1",
        "_meta": {},
        "product_count": shard_count,
        "product_shards": names,
        "product_shard_sha256": hashes,
        "products": [],
    }
    path = refs / "products.json"
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def test_manifest_driven_shard_count(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    path = _build(tmp_path, 16)
    data = load_product_catalog(path)
    assert len(data["products"]) == 16
    assert data["products"][0]["id"] == "p0"


def test_non_canonical_shard_sequence_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    path = _build(
        tmp_path,
        3,
        names=["products.part-001.json", "products.part-003.json", "products.part-002.json"],
    )
    with pytest.raises(ProductCatalogError):
        load_product_catalog(path)


def test_path_traversal_shard_name_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    path = _build(tmp_path, 1, names=["../outside.json"])
    with pytest.raises(ProductCatalogError):
        load_product_catalog(path)
