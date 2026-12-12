import premium_calculator

import plan_designer


def test_plan_price_delegates_to_shared_calculator_for_older_medical_age():
    product = {"type": "医疗险", "premium_per_10k": 300, "payment_choices": ["1年"]}
    expected = premium_calculator.calculate_premium(product, 65, "男", 2_000_000, "1年")
    actual = plan_designer.calculate_product_premium(product, 65, "男", 2_000_000, "年交")
    assert actual == expected


def test_missing_rate_is_not_replaced_by_magic_default():
    product = {"type": "重疾险", "payment_choices": ["20年"]}
    assert plan_designer.calculate_product_premium(product, 35, "男", 500_000, "20年") is None
    assert plan_designer._plan_product_has_supported_pricing(product) is False


def test_annual_products_must_explicitly_support_one_year_payment():
    supported = {"type": "医疗险", "payment_choices": ["1年"]}
    unsupported = {"type": "医疗险", "payment_choices": []}
    assert plan_designer._plan_product_has_supported_pricing(supported) is True
    assert plan_designer._plan_product_has_supported_pricing(unsupported) is False


def test_plan_coverage_period_is_derived_from_product():
    assert plan_designer._plan_coverage_period_label({"coverage_period": "至70周岁"}) == "至70周岁"
    assert plan_designer._plan_coverage_period_label({"coverage_period_is_lifetime": True}) == "终身"
    assert plan_designer._plan_coverage_period_label({}).startswith("未明确")
