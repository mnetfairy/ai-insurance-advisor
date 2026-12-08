#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 回归：治疗手段「宣称通道」与「限制通道」必须共用同一 canonical 压制清单。

官方 2.4.79 复扫残余（ai-insurance-advisor v2.4.79 · score 16 · LOW · verdict benign）：
  「Medical-treatment claims can remain published while the plan explicitly says
    they were suppressed.」

断言（全部基于**真实** references/products.json）：
  ① 对外宣称集合（_medical_treatment_claims）∩ canonical 压制清单 = ∅
     ⇒ 结构上不可能出现「已声明压制却仍对外宣称」的矛盾；
  ② 限制通道（_medical_treatment_unverified_limitation）给出的限制理由里
     出现的治疗手段，**不得**出现在同产品的对外宣称里；
  ③ fail-closed 兜底：命中压制清单的关键词，即便存在肯定表述也不得对外宣称。
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plan_designer as pd  # noqa: E402

PRODUCTS_JSON = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "references", "products.json")


def _products():
    with open(PRODUCTS_JSON, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("products") or []


def test_claims_never_conflict_with_canonical_suppressions():
    """不变式①：对外宣称集合 ∩ canonical 压制清单 = ∅。"""
    conflicts = []
    for p in _products():
        claims = set(pd._medical_treatment_claims(p))
        if not claims:
            continue
        sup = pd._medical_treatment_suppressions(p)
        bad = claims & set(sup)
        if bad:
            conflicts.append((p.get("name"), sorted(bad), sorted(sup)))
    assert not conflicts, "对外宣称与 canonical 压制清单冲突：%r" % (conflicts[:5],)


def test_limitation_reason_keywords_are_never_claimed():
    """不变式②：限制说明里点名的治疗手段不得同时对外宣称。"""
    conflicts = []
    for p in _products():
        lim = pd._medical_treatment_unverified_limitation(p)
        if not lim:
            continue
        reason = lim.get("reason") or ""
        claims = set(pd._medical_treatment_claims(p))
        for kw in pd._TREATMENT_CLAIMS:
            if kw in reason and kw in claims:
                conflicts.append((p.get("name"), kw))
    assert not conflicts, "限制说明与对外宣称矛盾：%r" % (conflicts[:5],)


def test_suppressed_keyword_is_fail_closed():
    """不变式③（合成用例）：命中压制清单 → 一律不得对外宣称。"""
    shapes = [
        {
            "name": "SDI4-SYNTH-结构化条件",
            "key_benefits": ["含CAR-T治疗费用报销"],
            "coverage_items": [
                {"name": "CAR-T治疗", "payment_status": "给付",
                 "conditions": ["需在指定医院使用"]},
            ],
        },
        {
            "name": "SDI4-SYNTH-除外条款",
            "key_benefits": ["不承担CAR-T治疗费用报销"],
        },
        {
            "name": "SDI4-SYNTH-介绍语境",
            "highlights": ["产品可咨询质子重离子治疗方案"],
        },
    ]
    for product in shapes:
        claims = set(pd._medical_treatment_claims(product))
        sup = pd._medical_treatment_suppressions(product)
        assert not (claims & set(sup)), (
            "被压制的治疗手段不得对外宣称：claims=%r sup=%r product=%r"
            % (claims, sup, product.get("name")))
