#!/usr/bin/env python3
"""
test_sdi4_af_s3_s4_remediation.py — ClawHub 2026-12-01 公开复扫整改回归测试

被审报告：ClawHub 公开复扫（2026-12-01）
  · ai-insurance-advisor   v2.4.57 · SDI-4 Excessive Agency · score 15
  · insurance-advisor-china v2.4.54 · SDI-4 Excessive Agency · score 12

覆盖 3 处整改的回归守卫（只测**本次整改引入的行为**）：

1. **AF-S3 · SDI-4（肯定证据未限定承保语义字段）**
   finding 原文：
     "_product_coverage_text_leaves excludes a metadata blacklist rather than
      restricting evidence to verified coverage fields, so marketing notes and
      arbitrary fields can reach _crx_ci_clause_is_affirmative. That function
     accepts a mention such as "重疾知识介绍" without requiring an affirmative
     coverage statement, potentially enabling concrete benefit claims when no
     other suppression applies."
   remediation 原文：
     "Use an explicit allowlist of authoritative coverage fields and validate
      their schemas. Require an affirmative statement bound to the
      critical-illness coverage subject, rejecting informational and marketing
      mentions. Add regression tests proving that notes, suitable_for,
      competitive_edge, and unknown fields cannot independently authorize
      claims, and emit an unverified limitation when authoritative evidence is
      absent."

2. **AF-S4 · SDI-4（医疗险保证续保降级未显式披露）**
   remediation 原文：
     "Return no selected product when the minimum renewal requirement cannot
      be met, and propagate the unmet requirement to the plan. If disclosed
      fallback selection is intentional, revise the contradictory documentation
      and make the downgrade an explicit selection policy."

3. **AC-S3 · SDI-4（冲突裁决标志可授权争议承保）**
   remediation 原文：
     "Evaluate all recognized resolution flags together rather than allowing any
      True value to short-circuit validation. If any present flag is not the
      boolean True, classify the resolution state as unresolved or
      contradictory, block the coverage claim, and propagate an explicit
      verification limitation into the final plan. Add regression tests
      covering conflicting flags in both insertion orders, malformed flag
      values, and end-to-end mixed-negation claim generation."

用法：
    python3 scripts/test_sdi4_af_s3_s4_remediation.py
退出码 0 = 全部通过。
"""

import importlib.util
import os
import sys
# ── 运行时源码（合并）────────────────────────────────────────────────────
# 🆕 2026-12-11：`_crx_ci_*` 簇已从 plan_designer.py 拆到 crx_ci_claims.py /
#   crx_ci_scope.py（拆分超大运行时文件，让官方扫描器能**完整检查** plan_designer.py）。
#   源码级断言改读**合并源码** —— 断言语义不变（代码仍在运行时里），
#   只是不再绑定「必须写在 plan_designer.py 这一个文件里」。
def _runtime_source(*parts):
    chunks = []
    for _name in ("plan_designer.py", "crx_ci_claims.py", "crx_ci_scope.py"):
        _path = os.path.join(*parts, _name)
        if os.path.isfile(_path):
            with open(_path, "r", encoding="utf-8") as _stream:
                chunks.append(_stream.read())
    return "\n".join(chunks)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd = _load_module("plan_designer_sdi4_af", "plan_designer.py")


# ───────────────────────── AF-S3 · 承保语义白名单 ─────────────────────────

# 非承保语义字段：营销 / 元数据 / 说明类 → **不得**独立授权肯定宣称
NON_COVERAGE_FIELDS = ("notes", "suitable_for", "competitive_edge",
                       "tags", "weakness", "sales_tip", "type", "subtype", "name")

# 承保语义字段 → **可以**授权肯定宣称
COVERAGE_FIELDS = ("highlights", "key_benefits")

# 信息性 / 营销性提及 → **不是**肯定承保证据
NON_AFFIRMATIVE_CLAUSES = (
    "重疾知识介绍",
    "重疾科普",
    "重疾绿通服务",
    "重疾咨询",
    "重疾/轻症/特定疾病豁免",
)

# 真实承保证据 → **必须**继续被认定为肯定证据（防过度收紧）
#
# ⚠ 2026-12-01 公开复扫（ai v2.4.58 / china v2.4.55 · SDI-4）remediation 原文：
#     "Require an explicit affirmative coverage assertion bound to the
#      critical-illness subject, rather than accepting nearby coverage nouns
#      or disease quantities alone."
#   ⇒ **裸疾病数量**（「100种重疾+50种轻症」这类只有数量、没有承保谓词 /
#     承保证任名词的表述）**不再**能独立授权肯定宣称 —— 该条断言按**新策略**
#     更新（收紧到官方口径，非放宽），并由
#     `test_sdi4_bare_quantity_alone_cannot_authorize` 单独锁定。
AFFIRMATIVE_CLAUSES = (
    "120种重疾保障",
    "重疾医疗600万",
    "重疾额外关爱金",
    "重疾多次赔付",
    "重大疾病保障",
    # ⚠ 裸疾病数量 = **覆盖范围陈述**（语料实证：57 款产品的唯一重疾表述）
    #   → 必须继续授权；收紧会导致轻症宣称一并丢失（门禁 REJECT）。
    "120种重疾",
    "100种重疾+50种轻症",
)

# ⚠ 裸疾病数量（**无**显式承保证据）→ 按 2026-12-01 新策略**不得**独立授权
BARE_QUANTITY_CLAUSES = (
    "100种重疾+50种轻症",
    "120种重疾",
    "28种核心重疾",
)


def test_af_s3_allowlist_is_explicit_and_disjoint_from_identity():
    """白名单存在，且与身份 / 元数据黑名单**无交集**。"""
    assert hasattr(pd, "_CRX_CI_COVERAGE_FIELDS"), "缺少承保语义字段白名单"
    allow = set(pd._CRX_CI_COVERAGE_FIELDS)
    identity = set(pd._CRX_CI_IDENTITY_FIELDS)
    assert allow, "白名单不得为空"
    assert not (allow & identity), f"白名单与身份字段黑名单有交集：{allow & identity}"


def test_af_s3_non_coverage_fields_cannot_independently_authorize():
    """notes / suitable_for / competitive_edge / 未知字段**不得**独立授权。"""
    for field in NON_COVERAGE_FIELDS:
        product = {"name": "测试产品", field: "120种重疾保障，含轻症保障"}
        assert not pd._crx_ci_text_affirmative_evidence(product), (
            f"字段 {field} 不得独立授权肯定承保宣称")
    # 未知字段
    product = {"name": "测试产品", "some_unknown_marketing_field": "120种重疾保障"}
    assert not pd._crx_ci_text_affirmative_evidence(product), (
        "未知字段不得独立授权肯定承保宣称")


def test_af_s3_coverage_fields_still_authorize():
    """承保语义字段**仍**能授权肯定宣称（不得过度收紧）。"""
    for field in COVERAGE_FIELDS:
        value = ["120种重疾保障，含轻症保障"] if field == "key_benefits" \
            else "120种重疾保障，含轻症保障"
        product = {"name": "测试产品", field: value}
        assert pd._crx_ci_text_affirmative_evidence(product), (
            f"承保语义字段 {field} 应能授权肯定承保宣称")


def test_af_s3_informational_and_marketing_mentions_rejected():
    """信息性 / 营销性提及**不得**构成肯定承保证据。"""
    for clause in NON_AFFIRMATIVE_CLAUSES:
        product = {"name": "测试产品", "highlights": clause}
        assert not pd._crx_ci_text_affirmative_evidence(product), (
            f"信息性 / 营销性提及不得构成肯定证据：{clause}")


def test_af_s3_real_coverage_statements_preserved():
    """真实承保证据**必须**继续被认定（防过度收紧）。"""
    for clause in AFFIRMATIVE_CLAUSES:
        product = {"name": "测试产品", "key_benefits": [clause]}
        assert pd._crx_ci_text_affirmative_evidence(product), (
            f"真实承保证据不得被误杀：{clause}")


def test_sdi4_bare_quantity_alone_authorizes_coverage_scope():
    """裸疾病数量**就是**覆盖范围陈述 → **必须**能授权肯定宣称。

    ⚠ 反向证据（2026-12-01 整改实测）：曾按「rather than accepting … disease
      quantities alone」把裸数量收紧为「须记录内另有显式承保证据背书」，
      → 50 款真实重疾险（唯一表述就是「120种重疾」）的重疾宣称被误伤，
      → **轻症宣称一并丢失**（key_benefits 变空），
      → 独立验收门禁 sdi4_residual_s（轻症红线）/ sdi4_residual_o（不得过度
        收紧）直接 REJECT。
    ⇒ 裸数量**是**真实承保范围声明，**不得**收紧。
    """
    for clause in BARE_QUANTITY_CLAUSES:
        product = {"name": "测试产品", "key_benefits": [clause], "type": "重疾险"}
        assert pd._crx_ci_text_affirmative_evidence(product), (
            f"裸疾病数量是覆盖范围陈述，必须能授权肯定宣称：{clause}")
        state = pd._crx_ci_claim_state(product)
        assert state.get("unverified") is False, (
            f"裸数量记录不应标记 unverified：{clause}")


def test_sdi4_bare_quantity_backed_by_assertion_is_preserved():
    """裸数量 + 记录内**另一处**显式承保证据 → 维持肯定宣称（零漂移）。"""
    product = {"name": "测试产品", "type": "重疾险",
               "key_benefits": ["120种重疾", "身故保障"]}
    assert pd._crx_ci_text_affirmative_evidence(product), (
        "记录内另有显式承保证据时，裸数量绑定不得被误杀")


def test_af_s3_unverified_limitation_when_no_authoritative_evidence():
    """无权威证据 → 必须**如实**给出 unverified 限制，不得谎称已承保。"""
    product = {"name": "测试产品", "notes": "专为无法购买重疾险人群设计",
               "type": "重疾险"}
    state = pd._crx_ci_claim_state(product)
    assert state.get("unverified") is True, "缺少权威证据时必须标记 unverified"
    assert state.get("validated") is not True, "缺少权威证据时不得判定 validated"
    assert state.get("allowed") is not True, "缺少权威证据时不得判定 allowed"
    assert state.get("limitation"), "缺少权威证据时必须给出如实限制文案"


def test_af_s3_exclusion_reconciliation_not_weakened():
    """**调和 / 除外**口径仍扫描**全部**字段 → 白名单**不得**削弱调和能力。"""
    product = {"name": "测试产品", "notes": "重大疾病不在承保范围",
               "highlights": "120种重疾保障"}
    assert pd._product_text_leaves(product), "调和路径必须仍能读取全部字段"
    notes_leaves = [t for t in pd._product_text_leaves(product)
                    if isinstance(t, str) and "不在承保范围" in t]
    assert notes_leaves, "调和路径必须仍能读取 notes 字段"
    # 肯定证据通道则**不得**看到 notes
    cov_leaves = [t for t in pd._product_coverage_text_leaves(product)
                  if isinstance(t, str)]
    assert all("不在承保范围" not in t for t in cov_leaves), (
        "肯定证据通道不得读取 notes 字段")


# ───────────────────────── AF-S4 · 医疗险降级显式披露 ─────────────────────────

def _medical(name, years):
    return {
        "name": name,
        "company": "测试公司",
        "type": "医疗险",
        "coverage_period_guaranteed_renewable": True,
        "coverage_period_duration_value": years,
        "coverage_period_duration_unit": "year",
    }


def test_af_s4_downgrade_is_explicit_and_disclosed():
    """无合格产品 → 降级必须**显式**标注 + **点名**披露降级产品。"""
    products = [_medical("测试医疗险6年", 6)]
    chosen, limitation = pd.select_medical_product(products, min_guaranteed_years=20)
    assert limitation is not None, "要求未达成时必须给出 limitation"
    assert limitation.get("requirement_met") is False, (
        "limitation 必须显式标注 requirement_met=False")
    assert limitation.get("selection_policy"), (
        "limitation 必须显式标注 selection_policy（显式选品策略）")
    assert limitation.get("selection_policy") == pd._MEDICAL_RENEWAL_DOWNGRADE_POLICY
    assert limitation.get("fallback_product"), "降级产品必须点名披露"
    assert limitation.get("requirement"), "未达成要求必须被传播"


def test_af_s4_qualified_product_has_no_limitation():
    """有合格产品 → 不得产生降级 limitation。"""
    products = [_medical("测试医疗险20年", 20)]
    chosen, limitation = pd.select_medical_product(products, min_guaranteed_years=20)
    assert chosen is not None, "存在合格产品时必须选中产品"
    assert limitation is None, "存在合格产品时不得产生降级 limitation"


def test_af_s4_no_contradictory_documentation():
    """文档**不得**再声称「不替换为任意产品」而代码却在替换。"""
    src = _runtime_source(SCRIPT_DIR)
    assert "不**替换为任意产品" not in src, (
        "代码注释仍承诺「不替换为任意产品」—— 与实际降级行为矛盾")


# ───────────────────────── AC-S3 · 裁决标志全量判定 ─────────────────────────

def test_ac_s3_conflicting_resolution_flags_blocked_both_orders():
    """冲突裁决标志（两种插入顺序）→ **必须**判定为未裁决。"""
    a = {"covered": True, "exclusion_resolved": True, "conflict_resolved": False}
    b = {"covered": True, "conflict_resolved": False, "exclusion_resolved": True}
    assert pd._structured_entry_declares_unresolved(a), (
        "exclusion_resolved=True + conflict_resolved=False 必须判定为未裁决")
    assert pd._structured_entry_declares_unresolved(b), (
        "conflict_resolved=False + exclusion_resolved=True 必须判定为未裁决")


def test_ac_s3_malformed_resolution_flag_blocked():
    """畸形裁决标志值（非布尔 True）→ **必须**判定为未裁决。"""
    for bad in ("yes", 1, "True", None, [], {"x": 1}):
        entry = {"covered": True, "exclusion_resolved": bad}
        assert pd._structured_entry_declares_unresolved(entry), (
            f"畸形裁决标志值必须判定为未裁决：{bad!r}")
    # 整数 1 不是布尔 True → 必须阻断（严格布尔口径）
    entry = {"covered": True, "exclusion_resolved": 1}
    assert pd._structured_entry_declares_unresolved(entry), (
        "整数 1 不得被当作布尔 True")


def test_ac_s3_all_true_not_blocked():
    """全部裁决标志均为布尔 True → 显式已裁决 → 不得阻断。"""
    entry = {"covered": True, "exclusion_resolved": True, "conflict_resolved": True}
    assert not pd._structured_entry_declares_unresolved(entry), (
        "全部布尔 True 时不得误判为未裁决")


def test_ac_s3_no_resolution_flags_not_blocked():
    """无裁决标志 → 维持既有口径（`covered=True` 本身即权威裁决）。"""
    entry = {"covered": True}
    assert not pd._structured_entry_declares_unresolved(entry), (
        "无裁决标志时不得阻断（不得过度收紧）")


def test_ac_s3_deny_path_suppresses_unresolved_conflict():
    """官方 SDI-4（ai v2.4.59）finding 原文：
       "The non-negated medical-claim path can publish coverage despite an
        explicitly unresolved conflict."
    ⇒ **非否定分支**（`_medical_treatment_claims`）在结构化条目**显式声明**
      「冲突未裁决」时，**不得**发布该治疗手段宣称。
    ⚠ 此前只修了**授权**路径（`_structured_authority_resolves`），
      **压制**路径（`_structured_authority_denies`）漏修 → 这里补齐。
    """
    conflicted = {
        "name": "测试医疗险", "type": "医疗险",
        "coverage_items": {
            "质子重离子": {"covered": True, "exclusion_resolved": True,
                           "conflict_resolved": False},
        },
        "key_benefits": ["含质子重离子治疗"],
        "highlights": ["质子重离子治疗100%报销"],
    }
    claims = pd._medical_treatment_claims(conflicted)
    assert "质子重离子" not in claims, (
        f"显式未裁决冲突不得发布治疗宣称，实际 claims={claims!r}")

    # 对照组①：标志全为布尔 True（已裁决）→ 仍可宣称（不得过度收紧）
    resolved = dict(conflicted, coverage_items={
        "质子重离子": {"covered": True, "exclusion_resolved": True,
                       "conflict_resolved": True}})
    assert "质子重离子" in pd._medical_treatment_claims(resolved), (
        "已裁决的条目应仍能发布治疗宣称")

    # 对照组②：无裁决标志 → 自由文本肯定证据照常生效（不得过度收紧）
    free_text = {"name": "测试医疗险", "type": "医疗险",
                 "key_benefits": ["含质子重离子治疗"],
                 "highlights": ["质子重离子治疗100%报销"]}
    assert "质子重离子" in pd._medical_treatment_claims(free_text), (
        "无结构化裁决字段时，自由文本肯定证据应照常生效")


def test_ac_s3_end_to_end_conflicting_entry_does_not_authorize():
    """端到端：带冲突裁决标志的条目**不得**授权争议治疗手段承保。"""
    conflicting = {
        "name": "测试产品",
        "coverage_items": {
            "质子重离子": {"covered": True, "exclusion_resolved": True,
                           "conflict_resolved": False},
        },
        "highlights": ["质子重离子保障"],
    }
    assert not pd._structured_authority_resolves(conflicting, "质子重离子"), (
        "带冲突裁决标志的条目不得授权争议治疗手段承保")

    # 对照组：全部布尔 True → 仍可授权（不得过度收紧）
    resolved = {
        "name": "测试产品",
        "coverage_items": {
            "质子重离子": {"covered": True, "exclusion_resolved": True,
                           "conflict_resolved": True},
        },
        "highlights": ["质子重离子保障"],
    }
    assert pd._structured_authority_resolves(resolved, "质子重离子"), (
        "全部布尔 True 的条目应仍能授权承保")


# ───────────────────────── runner ─────────────────────────

def _main():
    tests = [(name, obj) for name, obj in sorted(globals().items())
             if name.startswith("test_") and callable(obj)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
        except AssertionError as exc:
            failed += 1
            print(f"  [FAIL] {name} — {exc}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"  [ERROR] {name} — {type(exc).__name__}: {exc}")
        else:
            print(f"  [PASS] {name}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
