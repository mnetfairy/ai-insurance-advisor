#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""针对本轮修复的业务回归测试：期限、续保、保费一致性与需求缺口。"""

import os
import re
import sys

import pytest

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import needs_analyzer as na
import plan_designer as pd
import premium_calculator as pc


def test_guaranteed_renewal_years_are_not_insurance_period_years():
    cases = [
        ("1年（保证续保20年）", 20),
        ("1年（6年保证续保）", 6),
        ("1年（保证续保6年）", 6),
        ("20年保证续保", 20),
        ("6年保证续保", 6),
    ]
    for coverage_period, expected in cases:
        product = {
            "type": "医疗险",
            "coverage_period": coverage_period,
            "coverage_period_duration_value": 1 if coverage_period.startswith("1年（") else expected,
            "coverage_period_duration_unit": "year",
            "coverage_period_guaranteed_renewable": True,
            "coverage_period_is_lifetime": False,
            "coverage_period_parse_notes": None,
            "coverage_period_parse_quality": None,
        }
        assert pd._renewal_duration_years(product) == expected


def test_unstated_renewal_years_do_not_fall_back_to_one_year_period():
    product = {
        "type": "医疗险",
        "coverage_period": "1年（可续保）",
        "coverage_period_duration_value": 1,
        "coverage_period_duration_unit": "year",
        "coverage_period_guaranteed_renewable": True,
        "coverage_period_parse_notes": None,
    }
    assert pd._renewal_duration_years(product) is None


def test_coverage_year_uses_insurance_period_not_guaranteed_renewal_period():
    product = {
        "coverage_period": "1年（保证续保20年）",
        "coverage_period_duration_value": 1,
        "coverage_period_duration_unit": "year",
        "coverage_period_is_lifetime": False,
        "coverage_period_parse_quality": None,
    }
    assert pc._product_meets_coverage_year(product, 1) is True
    assert pc._product_meets_coverage_year(product, 2) is False
    assert pc._product_meets_coverage_year(product, 20) is False


def test_guarantee_only_year_is_not_treated_as_insurance_period():
    for years in (6, 20):
        product = {
            "coverage_period": f"{years}年保证续保",
            "coverage_period_duration_value": years,
            "coverage_period_duration_unit": "year",
            "coverage_period_guaranteed_renewable": True,
            "coverage_period_is_lifetime": False,
            "coverage_period_parse_quality": None,
        }
        assert pc._verified_coverage_duration(product)[0] == "unverifiable"
        assert pc._product_meets_coverage_year(product, 1) is False


def test_coverage_year_fallback_requires_single_unambiguous_source_period():
    clear_term = {
        "coverage_period": "20年",
        "coverage_period_duration_value": 20,
        "coverage_period_duration_unit": "year",
        "coverage_period_is_lifetime": False,
    }
    alternatives = {
        "coverage_period": "10/20/30年",
        "coverage_period_duration_value": 20,
        "coverage_period_duration_unit": "year",
        "coverage_period_is_lifetime": False,
    }
    clear_age = {
        "coverage_period": "至70周岁",
        "coverage_period_duration_value": 70,
        "coverage_period_duration_unit": "to_age",
        "coverage_period_is_lifetime": False,
    }
    assert pc._product_meets_coverage_year(clear_term, 20) is True
    assert pc._product_meets_coverage_year(alternatives, 20) is False
    assert pc._product_meets_coverage_year(clear_age, 20, age=35) is True
    assert pc._product_meets_coverage_year(clear_age, 20, age=35.0) is True
    assert pc._product_meets_coverage_year(clear_age, 20, age=35.5) is False


def test_lifetime_alternative_is_not_treated_as_definite_lifetime():
    product = {
        "coverage_period": "至70/80周岁/终身",
        "coverage_period_is_lifetime": True,
        "coverage_period_duration_value": 70,
        "coverage_period_duration_unit": "to_age",
        "coverage_period_parse_quality": None,
    }
    assert pc._verified_coverage_duration(product, age=35)[0] == "unverifiable"


def test_product_validity_status_is_disclosed_as_static_not_realtime():
    checked = {
        "validity_status": "在售新品",
        "validity_checked_at": "2026-12-05T10:00:00+08:00",
    }
    missing = {"validity_status": "信息缺失"}
    unchecked = {"validity_status": "在售老品"}

    assert "不代表实时在售" in pc._product_validity_disclaimer(checked)
    assert "未提供明确、可核验的在售依据" in pc._product_validity_disclaimer(missing)
    assert "缺少该产品独立核查日期" in pc._product_validity_disclaimer(unchecked)


def test_plan_and_comparison_use_same_critical_illness_pricing():
    product = {
        "id": "test-ci-20",
        "name": "测试重疾险",
        "type": "重疾险",
        "premium_per_10k": 300,
        "payment_choices": ["20年"],
    }
    expected = pc.calculate_premium(product, 56, "男", 500000, "20年")
    actual = pd.calculate_product_premium(product, 56, "男", 500000, "20年")
    assert expected == actual
    assert expected == 34500.0


def test_plan_and_comparison_use_same_medical_pricing_above_age_60():
    product = {"id": "test-medical", "name": "测试医疗险", "type": "医疗险"}
    expected = pc.calculate_premium(product, 61, "男", 1000000, "年交")
    actual = pd.calculate_product_premium(product, 61, "男", 1000000, "年交")
    assert expected == actual == 1500.0


def test_plan_pricing_never_invents_default_rate():
    missing_rate = {
        "type": "重疾险",
        "payment_choices": ["20年"],
    }
    unsupported_term = {
        "type": "重疾险",
        "premium_per_10k": 300,
        "payment_choices": ["10年"],
    }
    assert pc.calculate_premium(missing_rate, 35, "男", 500000, "20年") is None
    assert pd.calculate_product_premium(missing_rate, 35, "男", 500000, "20年") is None
    assert pd._plan_product_has_supported_pricing(missing_rate) is False
    assert pd._plan_product_has_supported_pricing(unsupported_term) is False


def test_plan_product_default_payment_terms_require_real_product_support():
    assert pd._plan_product_has_supported_pricing({
        "type": "重疾险", "premium_per_10k": 300, "payment_choices": ["20年"]
    }) is True
    assert pd._plan_product_has_supported_pricing({
        "type": "储蓄险", "premium_per_10k": 300, "payment_choices": ["10年"]
    }) is True
    assert pd._plan_product_has_supported_pricing({
        "type": "医疗险", "payment_choices": ["1年"]
    }) is True
    assert pd._plan_product_has_supported_pricing({
        "type": "意外险", "payment_choices": ["1年"]
    }) is True
    assert pd._plan_product_has_supported_pricing({
        "type": "医疗险", "payment_choices": []
    }) is False
    assert pd._plan_product_has_supported_pricing({
        "type": "意外险", "payment_choices": []
    }) is False


def test_needs_priority_gap_matches_medical_and_accident_gap():
    result = na.analyze_needs(
        age=35,
        gender="男",
        occupation="职员",
        has_family=False,
        family_members=1,
        has_child=False,
        child_age=None,
        has_house_mortgage=False,
        mortgage_balance=0,
        annual_income=200000,
        annual_expense=100000,
        existing_coverage={"定期寿险": 0, "重疾险": 0, "医疗险": 1000000, "意外险": 100000},
        annual_budget=30000,
    )
    items = {item["type"]: item for item in result["priority_list"]}
    assert items["医疗险"]["gap"] == 1000000
    assert items["意外险"]["gap"] == 900000


def test_needs_priority_omits_fully_covered_medical_and_accident():
    result = na.analyze_needs(
        age=35,
        gender="男",
        occupation="职员",
        has_family=False,
        family_members=1,
        has_child=False,
        child_age=None,
        has_house_mortgage=False,
        mortgage_balance=0,
        annual_income=200000,
        annual_expense=100000,
        existing_coverage={"定期寿险": 0, "重疾险": 0, "医疗险": 2000000, "意外险": 1000000},
        annual_budget=30000,
    )
    selected_types = {item["type"] for item in result["priority_list"]}
    assert "医疗险" not in selected_types
    assert "意外险" not in selected_types


def test_child_education_gap_never_becomes_negative_after_age_22():
    result = na.analyze_needs(
        age=45,
        gender="男",
        occupation="职员",
        has_family=False,
        family_members=2,
        has_child=True,
        child_age=23,
        has_house_mortgage=False,
        mortgage_balance=0,
        annual_income=200000,
        annual_expense=100000,
        existing_coverage={"定期寿险": 0, "重疾险": 0, "医疗险": 0, "意外险": 0},
        annual_budget=30000,
    )
    assert result["coverage_gap"]["身故保障缺口"]["建议保额"] == 200000


def test_needs_reject_fractional_age():
    with pytest.raises(ValueError, match="年龄|age"):
        na._validate_needs_inputs({
            "age": 35.5,
            "annual_income": 200000,
            "annual_expense": 100000,
            "annual_budget": 30000,
            "has_child": False,
            "has_house_mortgage": False,
            "mortgage_balance": 0,
            "existing_coverage": {},
        })


@pytest.mark.parametrize("bad_income", [float("nan"), float("inf"), -1, True, "200000"])
def test_needs_reject_invalid_financial_inputs(bad_income):
    with pytest.raises(ValueError):
        na._validate_needs_inputs({
            "age": 35,
            "annual_income": bad_income,
            "annual_expense": 100000,
            "annual_budget": 30000,
            "has_child": False,
            "has_house_mortgage": False,
            "mortgage_balance": 0,
            "existing_coverage": {},
        })


def test_real_library_one_year_coverage_records_keep_guaranteed_renewal_span(products):
    candidates = [
        product for product in products
        if product.get("is_active") is True
        and product.get("type") == "医疗险"
        and product.get("coverage_period_duration_unit") == "year"
        and product.get("coverage_period_duration_value") == 1
        and product.get("coverage_period_guaranteed_renewable") is True
        and isinstance(product.get("coverage_period"), str)
        and "保证续保" in product["coverage_period"]
    ]
    assert candidates, "真实产品库应包含1年保险期间且说明保证续保年限的医疗险"
    checked = 0
    for product in candidates:
        match = re.search(
            r"保证续保\s*(\d+)\s*年|(\d+)\s*年保证续保",
            product["coverage_period"],
        )
        if match:
            expected = int(match.group(1) or match.group(2))
            assert pd._renewal_duration_years(product) == expected
            checked += 1
    assert checked > 0
