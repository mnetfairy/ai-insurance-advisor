# -*- coding: utf-8 -*-
"""2026-12-23 ClawHub scan regression tests (insurance skills).

Official SDI-4 finding covered (ai v2.4.121 scan):
  scripts/plan_designer.py: "Full-width identifier continuations bypass the
  documented treatment-identifier boundary protection."
  remediation: "Perform identifier-boundary validation on the same canonical
  text used for treatment matching, checking the characters immediately before
  and after the normalized match; map accepted spans back to the original text
  only afterward. Share this boundary logic across free-text and structured
  resolvers, and add regression tests for full-width letter, digit, hyphen, and
  underscore continuations in both ..."

Architecture under test: ONE shared canonical boundary resolver
(`_canonical_identifier_boundary_holds`) used by BOTH the free-text occurrence
resolver (`_treatment_occurrences`) and the structured bare-string resolver
(`_structured_bare_string_matches`).
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plan_designer as PD  # noqa: E402

KW = PD._normalize_treatment_identifier("CAR-T")

# 全角延续字符：字母 / 数字 / 连字符 / 下划线
FULLWIDTH_CONTINUATIONS = [
    ("letter", "\uff38"),      # Ｘ
    ("digit", "\uff11"),       # １
    ("hyphen", "\uff0d"),      # －
    ("underscore", "\uff3f"),  # ＿
]


def _has_car_t_occurrence(text):
    return any(o[0] == "CAR-T" for o in PD._treatment_occurrences(text))


@pytest.mark.parametrize("label,cont", FULLWIDTH_CONTINUATIONS)
def test_free_text_fullwidth_continuation_is_not_an_occurrence(label, cont):
    text = "CAR-T" + cont
    assert not _has_car_t_occurrence(text), (
        "full-width %s continuation bypassed the identifier boundary: %r"
        % (label, PD._treatment_occurrences(text)))


@pytest.mark.parametrize("label,cont", FULLWIDTH_CONTINUATIONS)
def test_free_text_fullwidth_continuation_inside_chinese_text(label, cont):
    text = "\u542bCAR-T" + cont + "\u6cbb\u7597"
    assert not _has_car_t_occurrence(text), (
        "full-width %s continuation bypassed the identifier boundary: %r"
        % (label, PD._treatment_occurrences(text)))


@pytest.mark.parametrize("label,cont", FULLWIDTH_CONTINUATIONS)
def test_structured_resolver_rejects_fullwidth_continuation(label, cont):
    assert not PD._structured_treatment_identifier_matches("CAR-T" + cont, KW), (
        "structured resolver must not match CAR-T with a full-width %s continuation"
        % (label,))


@pytest.mark.parametrize("label,cont", FULLWIDTH_CONTINUATIONS)
def test_free_text_and_structured_resolvers_share_the_boundary_decision(label, cont):
    """自由文本 resolver 与结构化 resolver 必须给出**同一**边界结论。"""
    free_text = _has_car_t_occurrence("CAR-T" + cont)
    structured = PD._structured_treatment_identifier_matches("CAR-T" + cont, KW)
    assert free_text == structured, (
        "free-text and structured resolvers disagree on a full-width %s continuation"
        % (label,))


def test_ascii_continuation_still_rejected():
    assert not _has_car_t_occurrence("CAR-TX"), (
        "ASCII continuation must stay rejected")


def test_plain_occurrence_still_detected_with_original_offsets():
    text = "\u542bCAR-T\u6cbb\u7597"
    occ = PD._treatment_occurrences(text)
    assert ("CAR-T", 1, 6) in occ, (
        "plain CAR-T occurrence must survive the canonical boundary fix: %r" % (occ,))


def test_structured_plain_identifier_still_matches():
    assert PD._structured_treatment_identifier_matches("CAR-T", KW)
    assert PD._structured_treatment_identifier_matches("CAR-T\u6cbb\u7597", KW)


def test_compat_wrapper_uses_canonical_boundary():
    assert not PD._treatment_occurrence_respects_identifier_boundary(
        "CAR-T\uff38", "CAR-T", 0, 5), (
        "compat wrapper must judge the boundary on the canonical view")
    assert PD._treatment_occurrence_respects_identifier_boundary(
        "CAR-T", "CAR-T", 0, 5)
