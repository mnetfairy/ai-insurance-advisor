#!/usr/bin/env python3
"""Read-only loader for the lossless sharded insurance product catalog.

The public script interfaces remain unchanged: callers still receive the same
{"_meta": ..., "products": [...]} object they received from a plain products.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import re

_CATALOG_FORMAT = "openclaw-product-catalog-sharded-v1"
_SHARD_FORMAT = "openclaw-product-catalog-shard-v1"
_TEXT_CHUNKS_KEY = "__openclaw_product_text_chunks_v1__"
_TEXT_CHUNK_MAX_BYTES = 120
# 2026-12-14 (SDI-4 / AE1 recurrence >=3 times -> architecture change): the shard
# count is no longer hardcoded. The old implementation pinned 8 shard names, so any
# change of publish-side granularity made the runtime refuse the bundle (bad pack).
# New behaviour: shard names come from the manifest (product_shards) and are validated
# by a single canonical parser -- they must be a CONTIGUOUS products.part-NNN.json
# sequence (001..N); path traversal / skipped index / non-canonical name / empty list
# all fail closed.
_SHARD_NAME_RE = re.compile(r"^products\.part-(\d{3})\.json$")


def _canonical_shard_names(shard_names):
    """Normalise manifest shard names into a contiguous sequence; None when invalid."""
    if not isinstance(shard_names, list) or not shard_names:
        return None
    canonical = []
    for index, name in enumerate(shard_names, 1):
        if not isinstance(name, str):
            return None
        matched = _SHARD_NAME_RE.match(name)
        if not matched or int(matched.group(1)) != index:
            return None
        canonical.append(name)
    return canonical

class ProductCatalogError(ValueError):
    """The product catalog manifest or one of its shards is invalid."""


def _decode_value(value):
    if isinstance(value, dict):
        if _TEXT_CHUNKS_KEY in value:
            if set(value) != {_TEXT_CHUNKS_KEY}:
                raise ProductCatalogError("分片文本包装对象包含未预期字段")
            chunks = value[_TEXT_CHUNKS_KEY]
            if (
                not isinstance(chunks, list)
                or not all(isinstance(x, str) for x in chunks)
                or any(len(x.encode("utf-8")) > _TEXT_CHUNK_MAX_BYTES for x in chunks)
            ):
                raise ProductCatalogError("分片文本内容格式错误或片段超过长度上限")
            return "".join(chunks)
        return {key: _decode_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode_value(item) for item in value]
    return value


def load_product_catalog(product_file):
    """Load either the legacy monolithic JSON or a sharded publish manifest."""
    product_file = os.path.abspath(os.fspath(product_file))
    with open(product_file, "r", encoding="utf-8") as stream:
        data = json.load(stream)

    if not isinstance(data, dict):
        raise ProductCatalogError("产品库根节点必须是 JSON 对象")
    catalog_format = data.get("_catalog_format")
    if catalog_format is None:
        if not isinstance(data.get("products"), list):
            raise ProductCatalogError("传统产品库缺少 products 数组")
        return data
    if catalog_format != _CATALOG_FORMAT:
        raise ProductCatalogError(f"不支持的产品库格式：{catalog_format}")

    shard_names = data.get("product_shards")
    expected_count = data.get("product_count")
    if (
        _canonical_shard_names(shard_names) is None
        or isinstance(expected_count, bool)
        or not isinstance(expected_count, int)
        or expected_count < 0
        or not isinstance(data.get("_meta"), dict)
        or data.get("products") != []
    ):
        raise ProductCatalogError("产品库分片清单格式错误")

    base_dir = os.path.dirname(product_file)
    # Older v1 manifests remain readable. New manifests carry per-shard SHA-256
    # values so same-length, syntactically valid shard tampering is detected.
    shard_hashes = data.get("product_shard_sha256")
    if shard_hashes is not None and (
        not isinstance(shard_hashes, dict)
        or set(shard_hashes) != set(shard_names)
        or any(
            not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value.lower())
            for value in shard_hashes.values()
        )
    ):
        raise ProductCatalogError("产品分片 SHA-256 清单格式错误")

    products = []
    for index, shard_name in enumerate(shard_names, 1):
        shard_path = os.path.join(base_dir, shard_name)
        with open(shard_path, "rb") as stream:
            shard_raw = stream.read()
        if shard_hashes is not None and hashlib.sha256(shard_raw).hexdigest() != shard_hashes[shard_name]:
            raise ProductCatalogError(f"分片 {shard_name} SHA-256 校验失败")
        try:
            shard = json.loads(shard_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProductCatalogError(f"分片 {shard_name} 无法解析: {exc}") from exc
        if not isinstance(shard, dict) or not isinstance(shard.get("_shard"), dict):
            raise ProductCatalogError(f"分片 {shard_name} 缺少元数据")
        shard_meta = shard["_shard"]
        if (
            shard_meta.get("format") != _SHARD_FORMAT
            or shard_meta.get("index") != index
            or shard_meta.get("count") != len(shard_names)
            or not isinstance(shard.get("products"), list)
            or shard_meta.get("product_count") != len(shard["products"])
        ):
            raise ProductCatalogError(f"分片 {shard_name} 完整性校验失败")
        products.extend(_decode_value(product) for product in shard["products"])

    if len(products) != expected_count:
        raise ProductCatalogError(
            f"产品数量不一致：manifest={expected_count}, shards={len(products)}"
        )

    result = dict(data)
    result["products"] = products
    result["_meta"] = _decode_value(data["_meta"])
    result.pop("_catalog_format", None)
    result.pop("product_shards", None)
    result.pop("product_count", None)
    result.pop("product_shard_sha256", None)
    return result
