#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SDI-4 回归（ai 库）：**否定式 / 带描述性后缀的结构化标识**不得被当成肯定证据。

官方 2026-12-10 公开复扫（ai-insurance-advisor v2.4.88 · Excessive Agency ·
MEDIUM · confidence 0.99 · skillspector 2.13.7）finding 原文：

  "Medical coverage claims can override an explicit structured exclusion
   when its treatment identifier includes a descriptive suffix."

  explanation 原文：
    "Structured medical-treatment checks require exact normalized identifier
     equality, so an exclusion such as coverage_items={"CAR-T治疗": false} does
     not match the claim keyword "CAR-T". The record-level structured-exclusion
     collector repeats that exact-match restriction, while text-leaf scanning
     omits dictionary keys and boolean values, allowing affirmative text such as
     "含CAR-T治疗" to authorize the claim despite the explicit exclusion."

  remediation 原文：
    "Use one shared, schema-aware treatment-identifier resolver across
     structured authorization, denial, matching-entry collection, and
     record-level reconciliation. Recognize supported descriptive suffixes such
     as "治疗" while preserving identifier boundaries so "CAR-TX" does not match
     "CAR-T"; reconcile all matching entries and ensure negative, contradictory,
     or ambiguous decisions block affirmative free text and produce a
     verification limitation. Add regression tests for dictionary and list
     representations combining suffixed structured exclusions with affirmative
     text, checking both final benefits and limitation output."

同轮 china 库修复（commit ca2cd57 · v2.4.83 · 官方扫描 0 项）里的**同源缺陷**
一并守卫（外科式移植 · 本文件覆盖）：
  · 否定键 + 值为 True（coverage_items={"不保重疾保险金": true}）→ 不得算肯定证据；
  · 存疑标识 → 不得算肯定证据；
  · 前缀式结构化除外（"excluded CAR-T"）→ 必须压制。

⚠ 本文件的每条断言都**能真红**（每条都带**反向对照**）：
  · ① ② ③ ⑤ ⑥ ⑦ 在**修复前**必然失败（描述性后缀 / 否定键 / 多条目对账）；
  · ④ ⑧ ⑨ ⑩ 是**零回归**守卫（修复前即成立，改坏即红）。

用法：
    python3 scripts/test_sdi4_negated_structured_identifier.py
    python3 -m pytest -q scripts/test_sdi4_negated_structured_identifier.py
退出码 0 = 全部通过。
"""

import ast
import importlib.util
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(SCRIPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd = _load_module("plan_designer_sdi4_negated_ident", "plan_designer.py")

PLAN_DESIGNER = os.path.join(SCRIPT_DIR, "plan_designer.py")

CAR = "CAR-T"
CAR_NORM = "car-t"

_MED_BASE = {
    "name": "SDI4-SYNTH-否定式结构化标识",
    "type": "医疗险",
    "subtype": "百万医疗",
    "key_benefits": ["含CAR-T治疗"],
}

_CI_BASE = {
    "name": "SDI4-SYNTH-否定式重疾标识",
    "type": "重疾险",
    "subtype": "重疾险",
    "key_benefits": ["重疾保险金"],
}


def _ast_fn_src(src, name):
    """按函数名精确取 (sig, body)。"""
    try:
        tree = ast.parse(src)
    except Exception:
        return None, None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.name == name:
            seg = ast.get_source_segment(src, node)
            if seg is None:
                return None, None
            try:
                sig = ast.get_source_segment(src, node.args)
            except Exception:
                sig = None
            return sig, seg
    return None, None


def _fn_ast(src, fname):
    _sig, body = _ast_fn_src(src, fname)
    assert body, "源码级：定位不到 %s 函数体" % fname
    fn = ast.parse(body).body[0]
    doc_node = None
    if (fn.body and isinstance(fn.body[0], ast.Expr)
            and isinstance(fn.body[0].value, ast.Constant)
            and isinstance(fn.body[0].value.value, str)):
        doc_node = fn.body[0]
    return fn, doc_node


def _fn_calls(src, fname, callee):
    """该函数体内是否**真的调用**了 callee（忽略 docstring）。"""
    fn, doc = _fn_ast(src, fname)
    for node in ast.walk(fn):
        if node is doc:
            continue
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id == callee:
                return True
            if isinstance(f, ast.Attribute) and f.attr == callee:
                return True
    return False


def _fn_refs(src, fname, name):
    """该函数体内是否**引用**了 name（常量/函数名均可；忽略 docstring）。

    ⚠ 与 `_fn_calls` 的区别：`_fn_calls` 只认 **Call 节点**（= 真调用了某个函数）；
    `_fn_refs` 认 **Name 引用**（= 用到了某个常量/名字）。
    ⇒ 断言「用了某常量」必须用 `_fn_refs`：常量不可能被「调用」。
    """
    fn, doc = _fn_ast(src, fname)
    for node in ast.walk(fn):
        if node is doc:
            continue
        if isinstance(node, ast.Name) and node.id == name:
            return True
        if isinstance(node, ast.Attribute) and node.attr == name:
            return True
    return False


def _read_plan_designer():
    """**运行时源码（合并）** —— plan_designer.py + crx_ci_claims.py + crx_ci_scope.py

    🆕 2026-12-11：`_crx_ci_*` 簇拆到独立模块后，源码级断言不能再只读
    plan_designer.py 一个文件（`_crx_ci_structured_coverage_state` 等已搬家）→
    改为读**整个运行时**的合并源码：断言语义不变（代码仍在运行时里），
    只是不再绑定「必须写在 plan_designer.py 这一个文件里」。
    """
    chunks = []
    for _name in ("plan_designer.py", "crx_ci_claims.py", "crx_ci_scope.py"):
        _path = os.path.join(os.path.dirname(PLAN_DESIGNER), _name)
        if os.path.isfile(_path):
            with open(_path, "r", encoding="utf-8") as _stream:
                chunks.append(_stream.read())
    return "\n".join(chunks)


# ==================================================================
# ① 否定键 + 值为 True → 不得算**肯定证据**（医疗口径）
#    官方 explanation：否定键从不被检查，值 True 被当成肯定承保证据。
# ==================================================================
def test_negated_dictionary_key_with_true_value_is_not_affirmative():
    product = dict(_MED_BASE)
    product["coverage_items"] = {"不保CAR-T治疗": True}

    # 结构化否定闸必须命中（否定标识 + 肯定值 = 自相矛盾）
    assert pd._structured_authority_denies(product, CAR) is True, (
        "否定式结构化标识未触发结构化压制闸：%r"
        % (pd._structured_authority_denies(product, CAR),))
    states = pd._structured_authority_states(product, CAR_NORM)
    assert states and all(s != "affirmative" for s in states), (
        "否定键 + True 仍被算作肯定证据：%r" % (states,))
    # 不得授权
    assert pd._structured_authority_resolves(product, CAR) is False, (
        "否定键 + True 竟被用来授权：%r" % (states,))

    # 对外宣称必须被压制
    claims = pd._medical_treatment_claims(product)
    assert CAR not in claims, (
        "否定式结构化标识仍被对外宣称：%r" % (claims,))
    suffix = pd._medical_treatment_suffix(product)
    assert CAR not in suffix, (
        "否定式结构化标识仍进入方案保障文本：%r" % (suffix,))

    # 必须**如实透出核验限制**（官方 remediation：produce a verification limitation）
    lim = pd._medical_treatment_unverified_limitation(product)
    assert lim and "CAR-T" in (lim.get("reason") or ""), (
        "被压制的治疗手段未透出核验限制：%r" % (lim,))

    # 反向对照：肯定键 + True → 仍必须能宣称（断言不恒真）
    ok = dict(_MED_BASE)
    ok["coverage_items"] = {CAR: True}
    assert pd._medical_treatment_claims(ok) == [CAR], (
        "反向对照失败：肯定键 + True 应当能宣称 CAR-T：%r"
        % (pd._medical_treatment_claims(ok),))
    assert pd._structured_authority_denies(ok, CAR) is False, (
        "反向对照失败：肯定键 + True 不应触发压制闸")


# ==================================================================
# ② **描述性后缀**的结构化除外必须被识别（官方 finding 主用例）
#    coverage_items={"CAR-T治疗": false} → 必须匹配 "CAR-T"
# ==================================================================
def test_suffixed_structured_exclusion_is_recognized():
    product = dict(_MED_BASE)
    product["coverage_items"] = {"CAR-T治疗": False}

    assert pd._structured_authority_denies(product, CAR) is True, (
        "带描述性后缀的结构化除外未被识别：%r"
        % (pd._structured_authority_denies(product, CAR),))
    claims = pd._medical_treatment_claims(product)
    assert CAR not in claims, (
        "带描述性后缀的结构化除外被肯定文本覆盖：%r" % (claims,))
    suffix = pd._medical_treatment_suffix(product)
    assert CAR not in suffix, (
        "带描述性后缀的结构化除外仍进入方案保障文本：%r" % (suffix,))
    lim = pd._medical_treatment_unverified_limitation(product)
    assert lim and "CAR-T" in (lim.get("reason") or ""), (
        "带描述性后缀的结构化除外未透出核验限制：%r" % (lim,))

    # 其它受支持描述性后缀同样必须被识别
    for sfx in ("治疗", "疗法", "特药", "药品", "费用"):
        p = dict(_MED_BASE)
        p["coverage_items"] = {"CAR-T" + sfx: False}
        assert pd._structured_authority_denies(p, CAR) is True, (
            "描述性后缀「%s」未被识别为除外" % (sfx,))

    # 反向对照：标识边界（"CAR-TX"）**不得**被当成 CAR-T 的除外
    edge = dict(_MED_BASE)
    edge["coverage_items"] = {"CAR-TX": False}
    assert pd._structured_authority_denies(edge, CAR) is False, (
        "反向对照失败：CAR-TX 不得触发 CAR-T 的结构化压制闸")
    assert pd._medical_treatment_claims(edge) == [CAR], (
        "反向对照失败：CAR-TX 不得压制 CAR-T 的宣称：%r"
        % (pd._medical_treatment_claims(edge),))


# ==================================================================
# ③ list 形态（dict 条目 / 裸字符串）同样走**同一口径**
# ==================================================================
def test_suffixed_structured_exclusion_in_list_form():
    # ③-1 list 里的 dict 条目：标识带描述性后缀 + 显式否定
    p1 = dict(_MED_BASE)
    p1["covered_treatments"] = [{"treatment": "CAR-T治疗", "covered": False}]
    assert pd._structured_authority_denies(p1, CAR) is True, (
        "list 形态的带后缀结构化除外未被识别")
    assert CAR not in pd._medical_treatment_claims(p1), (
        "list 形态的带后缀结构化除外被肯定文本覆盖：%r"
        % (pd._medical_treatment_claims(p1),))

    # ③-2 list 里的裸字符串：否定式标识（否定键 + 值为 True 的等价形态）
    p2 = dict(_MED_BASE)
    p2["covered_treatments"] = ["不保CAR-T治疗"]
    assert pd._structured_authority_denies(p2, CAR) is True, (
        "裸字符串否定式标识未被压制")
    assert CAR not in pd._medical_treatment_claims(p2), (
        "裸字符串否定式标识被肯定文本覆盖：%r"
        % (pd._medical_treatment_claims(p2),))

    # ③-3 否定键 + True（dict 形态）→ 同 ①
    p3 = dict(_MED_BASE)
    p3["coverage_items"] = {"不保CAR-T治疗": True}
    assert pd._structured_authority_denies(p3, CAR) is True, (
        "否定键 + True 未触发结构化压制闸")

    # 反向对照：list 里的普通肯定条目 → 不得被误压制
    ok = dict(_MED_BASE)
    ok["covered_treatments"] = [{"treatment": CAR, "covered": True}]
    assert pd._structured_authority_denies(ok, CAR) is False, (
        "反向对照失败：肯定条目被误压制")
    assert pd._medical_treatment_claims(ok) == [CAR], (
        "反向对照失败：肯定条目不得压制 CAR-T 的宣称：%r"
        % (pd._medical_treatment_claims(ok),))


# ==================================================================
# ④ 标识边界：CAR-TX **不得**匹配 CAR-T（零回归守卫）
# ==================================================================
def test_identifier_boundary_is_preserved():
    for boundary in ("CAR-TX", "CAR-TX治疗", "CAR-TX excluded",
                     "excluded CAR-TX", "CAR-TX 除外"):
        # dict 键
        p = dict(_MED_BASE)
        p["coverage_items"] = {boundary: False}
        assert pd._structured_authority_denies(p, CAR) is False, (
            "标识边界被破坏：%r 触发了结构化压制闸" % (boundary,))
        # 共享解析器本身
        assert pd._structured_treatment_identifier_matches(
            boundary, CAR_NORM) is False, (
            "标识边界被破坏：%r 匹配了 CAR-T" % (boundary,))
        # list 里的裸字符串
        p2 = dict(_MED_BASE)
        p2["covered_treatments"] = [boundary]
        assert CAR in pd._medical_treatment_claims(p2), (
            "标识边界被破坏：%r 误压制了 CAR-T（claims=%r）"
            % (boundary, pd._medical_treatment_claims(p2)))

    # 反向对照：带描述性后缀的同一标识**必须**匹配
    assert pd._structured_treatment_identifier_matches(
        "CAR-T治疗", CAR_NORM) is True, (
        "反向对照失败：CAR-T治疗 必须匹配 CAR-T")
    assert pd._structured_treatment_identifier_matches(
        "不保CAR-T治疗", CAR_NORM) is True, (
        "反向对照失败：不保CAR-T治疗 必须匹配 CAR-T")
    assert pd._structured_treatment_identifier_matches(
        CAR, CAR_NORM) is True, (
        "反向对照失败：CAR-T 必须匹配 CAR-T")

    # 前缀 / 尾部否定词的剥离语义不变
    assert pd._strip_leading_negation("excluded CAR-T") == "CAR-T"
    assert pd._strip_leading_negation("CAR-TX excluded") == "CAR-TX excluded"
    assert pd._strip_leading_negation("excluded") == "excluded"
    assert pd._strip_leading_negation("不保CAR-T治疗") == "不保CAR-T治疗"


# ==================================================================
# ⑤ **所有**匹配条目都必须参与对账（不得只看第一个）
# ==================================================================
def test_all_matching_entries_are_reconciled():
    # 否定条目排在**第二个**：只看第一个就会漏掉 → 必须仍然压制
    p = dict(_MED_BASE)
    p["coverage_items"] = {CAR: True, "CAR-T治疗": False}
    assert pd._structured_authority_denies(p, CAR) is True, (
        "第二个匹配条目未参与对账（只看第一个）")
    assert CAR not in pd._medical_treatment_claims(p), (
        "第二个匹配条目未参与对账（只看第一个）：%r"
        % (pd._medical_treatment_claims(p),))

    # 否定条目排在**第一个**：同样必须压制
    p2 = dict(_MED_BASE)
    p2["coverage_items"] = {"CAR-T治疗": False, CAR: True}
    assert pd._structured_authority_denies(p2, CAR) is True, (
        "首个匹配条目（否定）未参与对账")

    # 反向对照：只有一个肯定条目 → 不得压制
    ok = dict(_MED_BASE)
    ok["coverage_items"] = {CAR: True}
    assert pd._structured_authority_denies(ok, CAR) is False, (
        "反向对照失败：单个肯定条目被误压制")

    # 反向对照：边界外的条目（CAR-TX）**不参与**对账 → 不得压制
    edge = dict(_MED_BASE)
    edge["coverage_items"] = {CAR: True, "CAR-TX": False}
    assert pd._structured_authority_denies(edge, CAR) is False, (
        "反向对照失败：CAR-TX 不得参与 CAR-T 的对账")


# ==================================================================
# ⑥ 记录级核对（record-level reconciliation）走**同一口径**
# ==================================================================
def test_record_level_reconciliation_uses_same_resolver():
    # 除外证据写在条目**其它字段**里 → 只有按标识关联才看得到
    p = dict(_MED_BASE)
    p["coverage_items"] = {
        "CAR-T治疗": {"covered": True, "payment_status": "不在承保范围"},
    }
    assert pd._structured_excluded_identifiers(p) == {CAR}, (
        "记录级核对未识别带描述性后缀的标识：%r"
        % (pd._structured_excluded_identifiers(p),))
    assert pd._record_exclusion_keywords(p) == {CAR}, (
        "记录级除外集合未识别带描述性后缀的标识：%r"
        % (pd._record_exclusion_keywords(p),))

    # 反向对照：CAR-TX 不得进入记录级除外集合
    edge = dict(_MED_BASE)
    edge["coverage_items"] = {
        "CAR-TX": {"covered": True, "payment_status": "不在承保范围"},
    }
    assert pd._structured_excluded_identifiers(edge) == set(), (
        "反向对照失败：CAR-TX 不得进入记录级除外集合：%r"
        % (pd._structured_excluded_identifiers(edge),))


# ==================================================================
# ⑦ 源码级守卫：**一处解析器 · 四处复用**（架构级修法 · 非词表补丁）
# ==================================================================
def test_shared_resolver_is_used_by_four_paths():
    src = _read_plan_designer()

    # ① 共享解析器必须存在
    assert "def _structured_treatment_identifier_matches(" in src, (
        "源码级：缺少共享的结构化标识解析器")
    assert "def _structured_identifier_decision_state(" in src, (
        "源码级：缺少「标识证据 × 值决定状态」的组合判定")

    # ② 四处必须**真的调用**同一个解析器
    for fname in ("_structured_authority_states",
                  "_structured_authority_denies",
                  "_structured_matching_entries",
                  "_structured_excluded_identifiers"):
        assert (_fn_calls(src, fname, "_structured_treatment_identifier_matches")
                or _fn_calls(src, fname,
                             "_structured_identifier_decision_state")), (
            "源码级：%s 未走共享标识解析器" % (fname,))

    # ③ 组合判定必须复用共享解析器 + 既有否定 / 存疑 helper（不新造判定）
    assert _fn_calls(src, "_structured_identifier_decision_state",
                      "_structured_treatment_identifier_matches"), (
        "源码级：组合判定未复用共享解析器")
    assert _fn_calls(src, "_structured_identifier_decision_state",
                      "_structured_text_is_negative"), (
        "源码级：组合判定未校验标识的否定语义")
    assert _fn_calls(src, "_structured_identifier_decision_state",
                      "_structured_text_is_uncertain"), (
        "源码级：组合判定未校验标识的存疑语义")

    # ④ 描述性后缀走 **schema 白名单**（不是往否定词表里加词）
    assert "_STRUCTURED_DESCRIPTIVE_SUFFIXES" in src, (
        "源码级：缺少受支持的描述性后缀白名单")
    assert _fn_refs(src, "_structured_treatment_identifier_matches",
                     "_STRUCTURED_DESCRIPTIVE_SUFFIXES"), (
        "源码级：共享解析器未使用描述性后缀白名单")
    # ⚠ 白名单必须真的参与「剥后缀」判定，而不是只在函数体里被提到：
    #   行为真值由 test_suffixed_structured_exclusion_is_recognized /
    #   test_identifier_boundary_is_preserved 独立断言（那两条是行为级）。

    # ⑤ 标识边界内核不得被绕过
    assert _fn_calls(src, "_structured_treatment_identifier_matches",
                      "_structured_bare_string_matches"), (
        "源码级：共享解析器未走标识边界内核")
    # ⚠ 2026-12-23（官方 SDI-4 公开复扫 · 「全角续写绕过标识边界保护」）架构更新：
    #   标识边界判定改为**单一 canonical 解析器**
    #   「_canonical_identifier_boundary_holds」—— 自由文本 resolver 与结构化
    #   resolver **共用**（官方 remediation 原文："Share this boundary logic
    #   across free-text and structured resolvers"）
    #   ⇒ 结构化侧不再直接调「_structured_is_identifier_char」，而是走共享内核；
    #     标识延续字符判定**仍在内核内**（「_is_identifier_continuation_char」
    #     →「_structured_is_identifier_char」，并额外覆盖全角形式）。
    #   ⇒ 断言从「该函数体内直接出现某个 helper 名」改为「结构化侧必须走共享
    #     canonical 边界内核」+「内核必须做标识延续字符判定」+「自由文本侧同样
    #     走共享内核」——**不放宽**原意（标识边界内核不得被绕过）。
    assert _fn_calls(src, "_structured_bare_string_matches",
                      "_canonical_identifier_boundary_holds"), (
        "源码级：结构化标识边界内核未走共享 canonical 边界解析器")
    assert _fn_calls(src, "_canonical_identifier_boundary_holds",
                      "_is_identifier_continuation_char"), (
        "源码级：canonical 边界内核未做标识延续字符判定")
    assert _fn_refs(src, "_is_identifier_continuation_char",
                     "_structured_is_identifier_char"), (
        "源码级：标识延续字符判定未覆盖 ASCII 标识延续字符集合")
    assert _fn_calls(src, "_treatment_occurrences",
                      "_canonical_identifier_boundary_holds"), (
        "源码级：自由文本 resolver 未走共享 canonical 边界解析器")

    # ⑥ 不得再出现「严格相等」式的结构化标识匹配（**四处**都要走解析器）
    for fname in ("_structured_authority_states",
                  "_structured_authority_denies",
                  "_structured_matching_entries"):
        _sig, body = _ast_fn_src(src, fname)
        assert body, "源码级：定位不到 %s" % (fname,)
        assert "_normalize_treatment_identifier(key) != norm_kw" not in body, (
            "源码级：%s 仍在用严格相等匹配结构化标识" % (fname,))
        assert "_normalize_treatment_identifier(ident) != norm_kw" not in body, (
            "源码级：%s 仍在用严格相等匹配结构化标识" % (fname,))


# ==================================================================
# ⑧ 否定键 + 值为 True（重疾口径 · china v2.4.83 同源修复 · 外科式移植）
# ==================================================================
def test_negated_ci_dictionary_key_with_true_value_is_suppressed():
    product = dict(_CI_BASE)
    product["coverage_items"] = {"不保重疾保险金": True}

    state = pd._crx_ci_structured_coverage_state(product)
    assert state == "contradictory", (
        "否定式结构化重疾标识未被判为 contradictory：%r" % (state,))

    claim = pd._crx_ci_claim_state(product)
    assert claim["allowed"] is False, (
        "否定式结构化重疾标识仍被当作肯定承保证据：%r" % (claim,))
    assert claim["validated"] is False, (
        "否定式结构化重疾标识仍被判为已验证：%r" % (claim,))

    limitation = claim["limitation"]
    assert limitation, "否定式结构化重疾标识未透出核验限制：%r" % (claim,)
    assert "重疾" in (limitation.get("reason") or ""), (
        "核验限制理由未点名重疾保障：%r" % (limitation,))

    # 反向对照：肯定键 + 值为 True → 仍必须能授权
    ok = dict(_CI_BASE)
    ok["coverage_items"] = {"重疾保险金": True}
    assert pd._crx_ci_claim_state(ok)["allowed"] is True, (
        "反向对照失败：肯定键 + True 应当能授权重疾宣称：%r"
        % (pd._crx_ci_claim_state(ok),))


# ==================================================================
# ⑨ 存疑标识 → 不得授权（negation **and** uncertainty）
# ==================================================================
def test_uncertain_structured_identifier_is_not_affirmative():
    product = dict(_CI_BASE)
    product["coverage_items"] = {"重疾保险金待核实": True}
    state = pd._crx_ci_structured_coverage_state(product)
    assert state == "ambiguous", (
        "存疑式结构化重疾标识未被压制：%r" % (state,))
    assert pd._crx_ci_claim_state(product)["allowed"] is False, (
        "存疑式结构化重疾标识仍被当作肯定承保证据：%r"
        % (pd._crx_ci_claim_state(product),))

    # 反向对照：确定肯定键 → 仍必须能授权
    ok = dict(_CI_BASE)
    ok["coverage_items"] = {"重疾保险金": True}
    assert pd._crx_ci_claim_state(ok)["allowed"] is True, (
        "反向对照失败：确定肯定键应当能授权")


# ==================================================================
# ⑩ 前缀式结构化除外（"excluded CAR-T"）→ 必须压制（零回归守卫）
# ==================================================================
def test_prefix_form_structured_exclusion_suppresses_claim():
    allowed = pd._medical_treatment_claims(dict(_MED_BASE))
    assert CAR in allowed, (
        "反向对照失败：未压制的记录本应能宣称 CAR-T，实际 %r" % (allowed,))

    denied = dict(_MED_BASE)
    denied["covered_treatments"] = ["excluded CAR-T"]
    state = pd._structured_bare_string_state("excluded CAR-T", CAR_NORM)
    assert state == "negative", (
        "前缀式除外未判为 negative（显式除外信号被吞）：%r" % (state,))
    claims = pd._medical_treatment_claims(denied)
    assert CAR not in claims, (
        "前缀式除外后仍对外宣称 CAR-T：%r" % (claims,))
    lim = pd._medical_treatment_unverified_limitation(denied)
    assert lim and "CAR-T" in (lim.get("reason") or ""), (
        "限制通道未如实报告被压制的 CAR-T：%r" % (lim,))


# ==================================================================
# ⑪ 源码级守卫：前缀 / 尾部否定剥离必须**真的**接在「规范化之前」
# ==================================================================
def test_source_uses_leading_negation_strip_before_normalize():
    src = _read_plan_designer()
    assert _fn_calls(src, "_structured_bare_string_state",
                      "_strip_leading_negation"), (
        "源码级：`_structured_bare_string_state` 未调用前缀否定剥离")
    assert _fn_calls(src, "_structured_bare_string_state",
                      "_strip_trailing_negation"), (
        "源码级：`_structured_bare_string_state` 未调用尾部否定剥离")
    _sig, body = _ast_fn_src(src, "_strip_leading_negation")
    assert body, "源码级：`_strip_leading_negation` 未定义"
    assert "_STRUCTURED_NEGATION_TOKENS" in body, (
        "源码级：前缀剥离未复用既有 `_STRUCTURED_NEGATION_TOKENS`")
    assert _fn_calls(src, "_crx_ci_structured_coverage_state",
                      "_structured_text_is_negative"), (
        "源码级：结构化重疾状态判定未校验标识的否定语义")
    assert _fn_calls(src, "_crx_ci_structured_coverage_state",
                      "_structured_text_is_uncertain"), (
        "源码级：结构化重疾状态判定未校验标识的存疑语义")


def _run_all():
    failures = []
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("  [PASS] %s" % name)
            except AssertionError as e:
                failures.append((name, str(e)))
                print("  [FAIL] %s: %s" % (name, e))
    print("\n%d 项失败" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(_run_all())
