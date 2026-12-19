# -*- coding: utf-8 -*-
"""2026-12-19 ClawHub public rescan regression tests (insurance skill).

Official SDI-4 findings covered:
  1) plan_designer.py: free-text treatment occurrence detection must apply the
     documented NFKC normalization — full-width identifiers and full-width
     exclusion evidence must not be silently ignored; the offset map back to
     the original text must be preserved for downstream slicing / field
     ownership / identifier-boundary checks.
  2) plan_designer.py: structured exclusion prefixes must be recognized after
     Unicode normalization (full-width / mixed-width "excluded" prefixes),
     while identifier boundaries stay intact ("CAR-TX" must not match "CAR-T").

Architecture under test: ONE shared canonical normalization pipeline
(`_canonical_text_view` / `_canonical_span`) shared by free-text prefiltering,
occurrence detection, identifier-boundary checks and exclusion reconciliation.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402

KW = PD._normalize_treatment_identifier("CAR-T")
FULLWIDTH_CAR_T = "\uff23\uff21\uff32\uff0d\uff34"              # ＣＡＲ－Ｔ
FULLWIDTH_EXCLUDED = "\uff45\uff58\uff43\uff4c\uff55\uff44\uff45\uff44"  # excluded
FULLWIDTH_NOT_COVERED = "\uff4e\uff4f\uff54 \uff43\uff4f\uff56\uff45\uff52\uff45\uff44"
CLAIM = "\u542bCAR-T\u6cbb\uff0cCAR-T "  # 含CAR-T，
FULL_CLAIM = "\u542bCAR-T\u6cbb\u7597\u8d39\u7528\u62a5\u9500"


def test_canonical_view_maps_offsets_back_to_original():
    text = FULLWIDTH_CAR_T + "X"
    normalized, starts, ends = PD._canonical_text_view(text)
    assert normalized == "CAR-TX"
    span = PD._canonical_span(starts, ends, 0, 5)
    assert span == (0, 5), "canonical span must map back to original offsets"


def test_fullwidth_identifier_detected_with_original_offsets():
    text = "\u542b" + FULLWIDTH_CAR_T + "\u6cbb\u7597"
    assert PD._text_mentions_treatment(text), (
        "full-width treatment identifier was ignored by the free-text prefilter")
    occ = PD._treatment_occurrences(text)
    assert ("CAR-T", 1, 6) in occ, (
        "full-width identifier not detected with original offsets: %r" % (occ,))
    assert text[1:6] == FULLWIDTH_CAR_T


def test_fullwidth_exclusion_evidence_detected():
    text = "CAR-T " + FULLWIDTH_NOT_COVERED
    spans = PD._negation_marker_spans(text)
    assert spans, "full-width English exclusion evidence was ignored"
    assert any(s[0] == 6 for s in spans), (
        "full-width exclusion span must map back to original offsets: %r" % (spans,))
    assert text[6:17] == FULLWIDTH_NOT_COVERED


@pytest.mark.parametrize("prefix,identifier", [
    (FULLWIDTH_EXCLUDED, FULLWIDTH_CAR_T),
    (FULLWIDTH_EXCLUDED, "CAR-T"),
    ("excluded", FULLWIDTH_CAR_T),
    ("excluded", "CAR-T"),
])
def test_exclusion_prefix_recognized_after_normalization(prefix, identifier):
    text = prefix + " " + identifier
    stripped = PD._strip_leading_negation(text)
    assert identifier in stripped, (
        "exclusion prefix was not stripped: %r -> %r" % (text, stripped))
    assert PD._structured_identifier_core(text) == KW, (
        "normalized exclusion prefix did not resolve to the treatment id: %r" % (text,))


def test_identifier_boundary_retained():
    assert not PD._structured_treatment_identifier_matches(
        "CAR-TX " + FULLWIDTH_EXCLUDED, KW), (
        "CAR-TX must not match CAR-T (identifier boundary broken)")
    assert PD._treatment_occurrences("CAR-TX \u4e0d\u8986\u76d6") == [], (
        "CAR-TX must not be reported as a CAR-T occurrence")


def test_fullwidth_structured_exclusion_suppresses_claim():
    product = {
        "name": "\u6d4b\u8bd5\u533b\u9669",
        "covered_treatments": [FULLWIDTH_EXCLUDED + " " + FULLWIDTH_CAR_T],
        "highlights": FULL_CLAIM,
    }
    claims = PD._medical_treatment_claims(product)
    assert not any("CAR-T" in c for c in claims), (
        "full-width structured exclusion ignored, CAR-T still claimed: %r" % (claims,))


def test_fullwidth_free_text_exclusion_suppresses_claim():
    product = {
        "name": "\u6d4b\u8bd5\u533b\u9669",
        "key_benefits": [FULL_CLAIM + "\uff0cCAR-T " + FULLWIDTH_EXCLUDED],
    }
    claims = PD._medical_treatment_claims(product)
    assert not any("CAR-T" in c for c in claims), (
        "full-width free-text exclusion ignored, CAR-T still claimed: %r" % (claims,))


def test_claim_without_exclusion_still_reported():
    product = {
        "name": "\u6d4b\u8bd5\u533b\u9669",
        "key_benefits": [FULL_CLAIM],
    }
    claims = PD._medical_treatment_claims(product)
    assert any("CAR-T" in c for c in claims), (
        "unconditional claim must still be reported: %r" % (claims,))
