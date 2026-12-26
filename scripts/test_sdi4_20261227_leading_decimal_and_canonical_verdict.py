#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2026-12-27 ClawHub public rescan regression tests (insurance skill).

Official SDI-4 finding #1 (premium_calculator.py, both libraries):
  "A leading-decimal coverage duration can be accepted as a longer whole-year
   period despite the documented rejection of fractional durations."

Official remediation #1:
  "Recognize complete numeric expressions, including leading-decimal forms such
   as `.5` and `．5`, and explicitly reject unsupported fractional durations
   rather than matching their integer suffixes. Enforce numeric-token boundaries
   consistently across year, month, day, and age-limit expressions. Add
   regression tests confirming that leading-decimal raw durations remain
   unverifiable even when their integer ..."

Official SDI-4 finding #2 (plan_designer.py, china v2.4.127):
  "Medical-benefit generation can claim a treatment while the same plan
   explicitly says that treatment was not claimed."

Official remediation #2:
  "Compute one record-level verdict per treatment and use it for both benefit
   generation and limitation reporting. Explicitly define how clear affirmative
   evidence interacts with ambiguous mentions: either suppress the claim and
   report it as unverified, or retain an independently supported claim while
   accurately describing only the ambiguous mention."

Architecture under test:
  * ONE canonical numeric expression (premium_calculator.
    _COVERAGE_DURATION_NUM_EXPR) shared by the duration-token recognizer AND
    the value extractor => a leading decimal / fraction is "unsupported"
    (fail-closed) and never degrades to the integer suffix.
  * ONE canonical record-level verdict (plan_designer.
    _medical_treatment_decision) shared by the benefit channel AND the
    limitation channel => a treatment can never be claimed by the plan while the
    same plan states that it was not claimed.

NOTE: this file is a local maintenance tool (excluded from the published
artifact by the test_*.py rule in .clawhubignore).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402
import premium_calculator as PC  # noqa: E402


# ---------------------------------------------------------------- duration
def test_leading_decimal_duration_is_unsupported():
    for raw in (".5\u5e74", "\uff0e5\u5e74", "1.5\u5e74", "1\uff0e5\u5e74", "1,000\u5e74"):
        tokens = PC._canonical_coverage_duration_tokens(raw)
        assert tokens == [("unsupported", None)], (raw, tokens)


def test_plain_integer_durations_still_parse():
    assert PC._canonical_coverage_duration_tokens("5\u5e74") == [("year", 5)]
    assert PC._canonical_coverage_duration_tokens("\u81f360\u5c81") == [("to_age", 60)]
    assert PC._canonical_coverage_duration_tokens("0-65\u5468\u5c81") == [("age", 65)]
    assert PC._canonical_coverage_duration_tokens("\u7ec8\u8eab") == [("lifetime", None)]


def test_leading_decimal_raw_duration_is_not_a_longer_whole_year():
    for raw in (".5\u5e74", "\uff0e5\u5e74"):
        product = {"coverage_period": raw}
        assert PC._raw_duration_matches_structured(product, "year", 5) is False, raw
    product = {"coverage_period": "5\u5e74"}
    assert PC._raw_duration_matches_structured(product, "year", 5) is True


def test_leading_decimal_duration_stays_unverifiable():
    """leading-decimal raw duration stays unverifiable even when its integer
    suffix would match the structured period."""
    for raw in (".5\u5e74", "\uff0e5\u5e74"):
        product = {"coverage_period": raw, "coverage_period_years": 5}
        verdict = PC._verified_coverage_duration(product)
        assert verdict[0] == "unverifiable", (raw, verdict)


# ------------------------------------------------------- medical treatment
def _synthetic_product(key_benefits, highlights=""):
    return {
        "name": "\u5408\u6210\u533b\u7597\u9669",
        "type": "\u533b\u7597\u9669",
        "key_benefits": list(key_benefits),
        "highlights": highlights,
    }


CASES = [
    ["\u542bCAR-T\u6cbb\u7597\u8d39\u7528\u62a5\u9500"],
    ["\u542bCAR-T\u6cbb\u7597\u8d39\u7528\u62a5\u9500",
     "\u7279\u836f\u670d\u52a1\u4ecb\u7ecd\uff1a\u5916\u8d2d\u836f\u76ee\u5f55\u4e0e\u8d28\u5b50\u91cd\u79bb\u5b50\u6cbb\u7597\u8bf4\u660e"],
    ["CAR-T\u6cbb\u7597\u8d39\u7528\u62a5\u9500", "\u9776\u5411\u836f\u8d54\u4ed8\u8303\u56f4\u4ee5\u6761\u6b3e\u4e3a\u51c6"],
    [],
]


def test_claim_channel_and_limitation_channel_never_contradict():
    for key_benefits in CASES:
        product = _synthetic_product(key_benefits)
        claims = PD._medical_treatment_claims(product)
        limitation = PD._medical_treatment_unverified_limitation(product)
        if limitation is None:
            continue
        reason = limitation.get("reason") or ""
        for kw in claims:
            assert kw not in reason, (key_benefits, kw, reason)


def test_canonical_decision_is_shared_by_both_channels():
    for key_benefits in CASES:
        product = _synthetic_product(key_benefits)
        claims = PD._medical_treatment_claims(product)
        decision = PD._medical_treatment_decision(product, claims)
        for kw in claims:
            assert decision[kw]["status"] == "allowed", (key_benefits, kw, decision[kw])
        for kw, item in decision.items():
            if item["status"] != "allowed":
                assert kw not in claims, (key_benefits, kw, item)


def test_informational_only_treatment_is_not_claimed_but_is_reported():
    product = _synthetic_product(["\u7279\u836f\u670d\u52a1\u4ecb\u7ecd\uff1a\u5916\u8d2d\u836f\u76ee\u5f55"])
    claims = PD._medical_treatment_claims(product)
    assert "\u5916\u8d2d\u836f" not in claims, claims
    limitation = PD._medical_treatment_unverified_limitation(product)
    assert limitation is not None, "informational mention must be reported"
    assert "\u5916\u8d2d\u836f" in (limitation.get("reason") or ""), limitation
