#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-20 ClawHub 公开复扫 SDI-4 回归测试。

官方 finding（scripts/plan_designer.py:1619-1621 原文）：
  "Nested payment-status fields bypass the documented closed-schema
   validation when placed under a metadata key."

官方 remediation 原文：
  "Exempt metadata fields only from being interpreted as payment decisions
   themselves; continue traversing any dictionary, list, or tuple stored
   beneath them. Validate metadata value types against an explicit schema
   and fail closed on unsupported shapes while preserving the traversal
   node budget. Add regression tests for unknown, empty, and malformed
   nested payment-status values under every metadata ..."

覆盖：
  · **每个**元数据键下嵌套的未知 / 空 / 畸形给付状态 → 必须 fail-closed
  · 元数据键下受支持的给付状态 → 仍然可解释（不误伤）
  · 元数据键的标量字符串 → 仍然**不是**给付决定字段（既有策略不回归）
  · 元数据值的非法形状（set）→ fail-closed
  · 遍历节点预算仍然生效
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402


METADATA_KEYS = sorted(PD._STRUCTURED_STATUS_METADATA_FIELDS)

# 未知 / 空 / 畸形取值（官方要求逐类覆盖）
BAD_STATUS_VALUES = ("approved", "paid", "PAID", "", "未知状态", None, 3, True, [], {})


def _container_dict(value):
    return {"inner": value}


def _container_list(value):
    return [value]


def _container_tuple(value):
    return (value,)


CONTAINERS = (_container_dict, _container_list, _container_tuple)


@pytest.mark.parametrize("metadata_key", METADATA_KEYS)
@pytest.mark.parametrize("container", CONTAINERS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("status_value", BAD_STATUS_VALUES, ids=lambda v: repr(v))
def test_nested_unknown_status_under_metadata_is_not_interpretable(
        metadata_key, container, status_value):
    """元数据键下的嵌套状态字段不得绕过封闭 schema。"""
    entry = {
        "covered": True,
        metadata_key: container({"payment_status": status_value}),
    }
    assert PD._structured_status_is_interpretable(entry) is False


@pytest.mark.parametrize("metadata_key", METADATA_KEYS)
@pytest.mark.parametrize("container", CONTAINERS, ids=lambda f: f.__name__)
def test_deeply_nested_unknown_status_under_metadata_is_not_interpretable(
        metadata_key, container):
    """再深一层嵌套同样不得绕过。"""
    entry = {
        "covered": True,
        metadata_key: container({"level1": {"level2": {"payment_status": "approved"}}}),
    }
    assert PD._structured_status_is_interpretable(entry) is False


@pytest.mark.parametrize("metadata_key", METADATA_KEYS)
@pytest.mark.parametrize("container", CONTAINERS, ids=lambda f: f.__name__)
def test_nested_supported_status_under_metadata_stays_interpretable(
        metadata_key, container):
    """元数据键下受支持的给付状态不得被误判为不可解释。"""
    entry = {
        "covered": True,
        metadata_key: container({"inner": {"payment_status": "已承保"}}),
    }
    assert PD._structured_status_is_interpretable(entry) is True


@pytest.mark.parametrize("metadata_key", METADATA_KEYS)
def test_metadata_scalar_is_not_a_decision_field(metadata_key):
    """元数据键的标量值仍然不是给付决定字段（既有策略不回归）。"""
    entry = {"covered": True, metadata_key: "approved（历史系统说明字段）"}
    assert PD._structured_status_is_interpretable(entry) is True


@pytest.mark.parametrize("metadata_key", METADATA_KEYS)
def test_metadata_unsupported_shape_fails_closed(metadata_key):
    """元数据值类型落在显式 schema 之外 → fail-closed。"""
    entry = {"covered": True, metadata_key: {"a", "b"}}
    assert PD._structured_status_is_interpretable(entry) is False


def test_nested_unknown_status_under_metadata_suppresses_claim():
    """产品级回归：元数据下的未知给付状态不得授权治疗给付。"""
    product = {
        "name": "元数据嵌套给付状态测试险",
        "treatment_coverage": {
            "CAR-T": {
                "covered": True,
                "payment_status_note": {"legacy": {"payment_status": "approved"}},
            }
        },
        "highlights": "含CAR-T治疗费用报销",
    }
    entry = product["treatment_coverage"]["CAR-T"]
    assert PD._structured_status_is_interpretable(entry) is False
    assert PD._structured_authority_denies(product, "CAR-T") is True
    assert PD._structured_authority_resolves(product, "CAR-T") is False
    assert "CAR-T" not in PD._medical_treatment_claims(product)


def test_traversal_node_budget_still_fails_closed():
    """节点预算仍然生效（超预算 → 不可解释）。"""
    node = {"covered": True, "payment_status": "已承保"}
    for _ in range(PD._STRUCTURED_STATUS_MAX_NODES + 10):
        node = {"nested": node}
    assert PD._structured_status_is_interpretable(node) is False
