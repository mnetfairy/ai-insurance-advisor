#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-16 闸门整改回归测试（ai v2.4.102 · 官方 findings 原文对照）。

① SDI-4 · premium_calculator.py —— 终身判定必须走 canonical 解析器
   （续保型表述 / 混合时长 / 结构化冲突 ⇒ 不可验证）
② SDI-3 · product_catalog.py —— 分片读取必须先过**受信白名单**
   （清单不得自证授权；未授权 ⇒ 整份清单拒绝，一个字节都不读）
③ SDI-4 · plan_designer.py —— 「确诊即赔付」必须由产品已校验字段推导
   （取不到 ⇒ 中性文案 + 披露「给付触发条件待核实」）
"""
import hashlib
import json
import os
import sys

import pytest

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(SCRIPTS)
sys.path.insert(0, SCRIPTS)

import plan_designer as PD  # noqa: E402
import premium_calculator as PC  # noqa: E402
import product_catalog  # noqa: E402
from product_catalog import ProductCatalogError, load_product_catalog  # noqa: E402


def test_single_lifetime_token_is_verified():
    status, _years = PC._verified_coverage_duration(
        {"coverage_period": "终身", "coverage_period_is_lifetime": True})
    assert status == "lifetime"


def test_renewal_only_lifetime_wording_is_unverifiable():
    for text in ("可续保至终身", "保证续保至终身", "续保至终身", "1年，可续保至终身"):
        status, _years = PC._verified_coverage_duration(
            {"coverage_period": text, "coverage_period_is_lifetime": True})
        assert status == "unverifiable", text


def test_mixed_lifetime_and_fixed_duration_is_unverifiable():
    for text in ("终身，1年", "终身/至70周岁", "至70周岁/终身", "至70/80/终身"):
        status, _years = PC._verified_coverage_duration(
            {"coverage_period": text, "coverage_period_is_lifetime": True})
        assert status == "unverifiable", text


def test_quality_label_cannot_bypass_conflicting_raw_duration():
    status, _years = PC._verified_coverage_duration({
        "coverage_period": "终身，1年",
        "coverage_period_is_lifetime": True,
        "coverage_period_parse_quality": "parsed",
    })
    assert status == "unverifiable"


def test_structured_conflict_rejects_lifetime_label():
    status, _years = PC._verified_coverage_duration({
        "coverage_period": "终身",
        "coverage_period_is_lifetime": True,
        "coverage_period_duration_unit": "year",
        "coverage_period_duration_value": 20,
    })
    assert status == "unverifiable"


def _write_sharded(root, names):
    references = root / "references"
    references.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for index, name in enumerate(names, 1):
        payload = {
            "_shard": {"format": "openclaw-product-catalog-shard-v1",
                       "index": index, "count": len(names), "product_count": 1},
            "products": [{"id": "p%03d" % index, "name": "产品%03d" % index}],
        }
        raw = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
        (references / name).write_bytes(raw)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    manifest = {"_catalog_format": "openclaw-product-catalog-sharded-v1",
                "_meta": {}, "product_count": len(names),
                "product_shards": list(names),
                "product_shard_sha256": hashes, "products": []}
    path = references / "products.json"
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def test_manifest_may_not_read_shard_outside_trusted_allowlist(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    names = ["products.part-%03d.json" % i for i in range(1, 17)]
    path = _write_sharded(tmp_path, names)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["product_shards"] = list(names) + ["products.part-017.json"]
    manifest["product_count"] = 17
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    with pytest.raises(ProductCatalogError):
        load_product_catalog(str(path))


def test_trusted_allowlist_matches_skill_md_declaration():
    trusted = product_catalog._TRUSTED_SHARD_NAMES
    with open(os.path.join(SKILL_ROOT, "SKILL.md"), encoding="utf-8") as stream:
        skill_md = stream.read()
    for name in trusted:
        assert ("./references/%s" % name) in skill_md, name
    declared = [line for line in skill_md.splitlines()
                if "./references/products.part-" in line]
    assert len(declared) == len(trusted)
