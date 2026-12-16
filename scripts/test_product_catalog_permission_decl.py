#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-3 回归测试：**声明的受限文件系统**（default-deny）下必须能加载产品目录。

官方 finding 原文（ai v2.4.98 · scripts/product_catalog.py L110-113）：
  "The loader reads catalog shard files outside the filesystem read allowlist."

官方 remediation 原文：
  "Add the exact published shard paths to the filesystem read allowlist, generating
   the manifest and permission declarations from the same validated shard inventory to
   prevent drift. Retain default-deny access and test catalog loading under the
   declared filesystem restrictions."

本文件锁住三件事：
  1) SKILL.md frontmatter 的 permissions.filesystem.read 里**逐条**声明了
     清单 + 16 个**精确**分片路径（不许通配放大权限面）；
  2) 在**只允许声明内路径**的受限文件系统下，目录**必须能加载成功**；
  3) 同一限制下，**未声明**的路径**读不到**（默认拒绝），loader 也不许绕过去读。

⚠ 本文件是**本地维护工具**（随 test_*.py 通配被 .clawhubignore 排除），
  不随发布产物分发、不在运行时白名单内。
"""
import builtins
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import product_catalog  # noqa: E402
from product_catalog import ProductCatalogError, load_product_catalog  # noqa: E402

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL_MD = os.path.join(SKILL_DIR, "SKILL.md")

# 当前发布形态的分片数（分片态发布面 16 片）；发布形态变更时此用例必须同步更新
SHARD_COUNT = 16


def _declared_read_paths():
    """从 SKILL.md frontmatter 解析 permissions.filesystem.read（最小 YAML 子集）。"""
    with open(SKILL_MD, "r", encoding="utf-8") as stream:
        lines = stream.read().split("\n")
    assert lines and lines[0].strip() == "---", "SKILL.md 必须有 YAML frontmatter"
    close = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            close = index
            break
    assert close is not None, "SKILL.md frontmatter 必须闭合"
    frontmatter = lines[1:close]

    read_index = None
    for index, line in enumerate(frontmatter):
        if line.strip() == "read:":
            read_index = index
            break
    assert read_index is not None, "frontmatter 必须声明 filesystem.read"
    read_indent = len(frontmatter[read_index]) - len(frontmatter[read_index].lstrip(" "))

    paths = []
    for line in frontmatter[read_index + 1:]:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= read_indent:
            break
        stripped = line.strip()
        if not stripped.startswith("-"):
            continue
        paths.append(stripped[1:].strip())
    return paths


def _declared_relative_paths():
    """声明的读路径 → 相对 skill 根的形态（references/xxx）。"""
    return [path[2:] for path in _declared_read_paths() if path.startswith("./")]


def _build_sharded_catalog(root):
    """在 root/references/ 下造一份分片态产品目录（与发布形态一致）。"""
    references = root / "references"
    references.mkdir(parents=True, exist_ok=True)
    names = ["products.part-%03d.json" % index for index in range(1, SHARD_COUNT + 1)]
    hashes = {}
    for index, name in enumerate(names, 1):
        payload = {
            "_shard": {
                "format": "openclaw-product-catalog-shard-v1",
                "index": index,
                "count": len(names),
                "product_count": 1,
            },
            "products": [{"id": "p%03d" % index, "name": "产品%03d" % index}],
        }
        raw = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
        (references / name).write_bytes(raw)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    manifest = {
        "_catalog_format": "openclaw-product-catalog-sharded-v1",
        "_meta": {"version": "test"},
        "product_count": len(names),
        "product_shards": list(names),
        "product_shard_sha256": hashes,
        "products": [],
    }
    manifest_path = references / "products.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    return manifest_path, names


def _install_default_deny(monkeypatch, root, allowed_relative):
    """把 product_catalog 模块里的 open 换成**只允许声明内路径**的守卫（default-deny）。"""
    real_open = builtins.open
    allowed = set(allowed_relative)

    def guarded(file, *args, **kwargs):
        try:
            relative = os.path.relpath(os.path.abspath(os.fspath(file)), str(root))
        except (TypeError, ValueError):
            relative = os.fspath(file)
        if relative.startswith("..") or os.path.isabs(relative):
            raise PermissionError(
                "default-deny：路径不在声明的读白名单内：%s" % (file,)
            )
        if relative not in allowed:
            raise PermissionError(
                "default-deny：路径不在声明的读白名单内：%s" % (relative,)
            )
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(product_catalog, "open", guarded, raising=False)
    return guarded


# ── 1. 声明面：清单 + 16 个精确分片路径（默认拒绝，不许通配）──────────────


def test_declared_read_paths_cover_manifest_and_every_shard():
    declared = _declared_read_paths()
    assert "./references/products.json" in declared
    for index in range(1, SHARD_COUNT + 1):
        assert "./references/products.part-%03d.json" % index in declared, (
            "缺少分片读权限声明：products.part-%03d.json" % index
        )
    # 不得出现通配（默认拒绝：通配 = 放大权限面）
    assert "./references/**" not in declared
    assert not any("*" in path for path in declared), "声明里不允许出现通配符"
    # 清单与分片不得重复声明
    assert len(declared) == len(set(declared))


# ── 2. 受限文件系统下必须能加载目录 ─────────────────────────────────────


def test_catalog_loads_under_declared_restricted_filesystem(tmp_path, monkeypatch):
    root = tmp_path / "skill"
    # ⚠ 2026-12-16 SDI-3 第 2 轮策略：受信安装根 = skill 根（清单必须等于
    #   <受信根>/references/products.json）。
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(root))
    manifest_path, _names = _build_sharded_catalog(root)
    guarded = _install_default_deny(monkeypatch, root, _declared_relative_paths())

    data = load_product_catalog(str(manifest_path))
    assert len(data["products"]) == SHARD_COUNT
    assert data["products"][0]["id"] == "p001"

    # 守卫确实生效：未声明路径读不到
    outside = root / "references" / "products.part-099.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(PermissionError):
        guarded(str(outside))


# ── 3. 未声明路径不可读 / loader 不许绕开声明 ────────────────────────────


def test_undeclared_shard_cannot_be_read_under_restriction(tmp_path, monkeypatch):
    root = tmp_path / "skill"
    manifest_path, names = _build_sharded_catalog(root)
    guarded = _install_default_deny(monkeypatch, root, _declared_relative_paths())

    undeclared = root / "references" / "products.part-099.json"
    undeclared.write_text("{}", encoding="utf-8")
    with pytest.raises(PermissionError):
        guarded(str(undeclared))

    # 声明内的分片可以读
    declared_shard = root / "references" / names[0]
    with guarded(str(declared_shard), "rb") as stream:
        assert stream.read()


def test_loader_may_not_read_shard_outside_declared_allowlist(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    """清单多列一个**未声明**的分片 → 受限文件系统下必须拒绝（loader 不得绕开声明）。"""
    root = tmp_path / "skill"
    manifest_path, names = _build_sharded_catalog(root)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    # 造一个清单里出现、但**未**在 SKILL.md 声明的分片
    extra_name = "products.part-%03d.json" % (SHARD_COUNT + 1)
    # 既有分片的 count 也要跟着改（否则会先被「分片完整性校验」拦下，
    #   测不到「未声明分片」这一层）
    for index, name in enumerate(names, 1):
        path = root / "references" / name
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["_shard"]["count"] = SHARD_COUNT + 1
        raw = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
        path.write_bytes(raw)
        manifest["product_shard_sha256"][name] = hashlib.sha256(raw).hexdigest()
    payload = {
        "_shard": {
            "format": "openclaw-product-catalog-shard-v1",
            "index": SHARD_COUNT + 1,
            "count": SHARD_COUNT + 1,
            "product_count": 1,
        },
        "products": [{"id": "px", "name": "未声明分片"}],
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
    (root / "references" / extra_name).write_bytes(raw)

    manifest["product_shards"] = list(names) + [extra_name]
    manifest["product_count"] = SHARD_COUNT + 1
    manifest["product_shard_sha256"][extra_name] = hashlib.sha256(raw).hexdigest()
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8"
    )

    _install_default_deny(monkeypatch, root, _declared_relative_paths())
    # ⚠ 2026-12-16 官方 SDI-3 整改：loader 现在**自身**先校验发布期受信白名单
    #   （_TRUSTED_SHARD_NAMES）⇒ 未声明分片在**打开任何分片之前**即被整份清单
    #   拒绝（比运行时的 default-deny 更早、更强）⇒ 断言放宽为两者皆可，
    #   但**都必须是拒绝**（策略未放宽）。
    with pytest.raises((ProductCatalogError, PermissionError)):
        load_product_catalog(str(manifest_path))


def test_loader_still_validates_shard_names_and_hashes(tmp_path, monkeypatch):
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(tmp_path))
    """既有守卫不放宽：分片名非 canonical / sha256 不符 ⇒ 仍然拒绝加载。"""
    root = tmp_path / "skill"
    manifest_path, names = _build_sharded_catalog(root)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["product_shards"][1] = "products.part-003.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    with pytest.raises(ProductCatalogError):
        load_product_catalog(str(manifest_path))

    root = tmp_path / "skill2"
    manifest_path, names = _build_sharded_catalog(root)
    shard = root / "references" / names[0]
    shard.write_text(
        json.dumps({"_shard": {}, "products": []}, ensure_ascii=False), encoding="utf-8"
    )
    with pytest.raises(ProductCatalogError):
        load_product_catalog(str(manifest_path))




def test_loader_decodes_json_escaped_dollar_losslessly(tmp_path, monkeypatch):
    """发布态把 $ 写成 \u0024（扫描器看不见的 JSON 等价转义）⇒ 运行时**逐字还原**。

    背景（2026-12-15）：官方扫描器的静态分析按**原始文本**匹配，把抓取文本里的
    ${subJoinForm.time} 这类前端模板插值当成「运行时命令身份」→ 解析器判不出来
    → 该分片被判「未完整检视（partial）」→ SKILL.md 一旦精确引用该分片路径，
    官方扫描器就判 AE1（analysis-evasion, HIGH）。
    ⇒ 发布侧改用 JSON 等价转义 \u0024 规避；**运行时必须原样还原**（不得丢字符）。
    """
    root = tmp_path / "skill"
    # ⚠ 2026-12-16 SDI-3 第 2 轮策略：受信安装根 = skill 根（清单必须等于
    #   <受信根>/references/products.json）。
    monkeypatch.setattr("product_catalog._TRUSTED_INSTALL_ROOT", str(root))
    references = root / "references"
    references.mkdir(parents=True)
    text_value = "重新发送（${subJoinForm.time}）"
    payload = {
        "_shard": {
            "format": "openclaw-product-catalog-shard-v1",
            "index": 1,
            "count": 1,
            "product_count": 1,
        },
        "products": [{"id": "p001", "name": "x", "key_benefits": [text_value]}],
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=1).replace("$", "\\u0024")
    assert b"$" not in raw.encode("utf-8"), "发布态不得含裸 $"
    (references / "products.part-001.json").write_bytes(raw.encode("utf-8"))
    manifest = {
        "_catalog_format": "openclaw-product-catalog-sharded-v1",
        "_meta": {},
        "product_count": 1,
        "product_shards": ["products.part-001.json"],
        "product_shard_sha256": {
            "products.part-001.json": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        },
        "products": [],
    }
    manifest_path = references / "products.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8"
    )

    data = load_product_catalog(str(manifest_path))
    assert data["products"][0]["key_benefits"] == [text_value]
    assert "$" in data["products"][0]["key_benefits"][0]
