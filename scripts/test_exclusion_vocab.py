#!/usr/bin/env python3
"""
除外/否定词表 · **结构性漂移守卫**（单一事实源 / 超集不变量 / 通用模式）

为什么需要这个文件（背景）
────────────────────────
本 skill 的 ClawHub 安全审计在 2026-11-24 / 11-25 / 11-26 连续三轮报出
**同一族**的 Excessive Agency 问题（SDI-4 残余 V/W/X/Y/Z/AA/AB/AC），
每一轮的点名都不同、但**根因相同**：

    否定/除外语义在代码里维护了**多份互相独立**的词表 ——
      ① 自由文本侧  _NEG_MARKERS_FORWARD / _NEG_MARKERS_BACKWARD / _NEG_MARKERS_BOTH
      ② 结构化侧    _STRUCTURED_NEGATION_TOKENS
      ③ 主体级侧    _CRX_EXCLUSION_MARKERS
      ④ 类别级侧    _CRX_CI_EXCLUSION_MARKERS

    官方每轮复扫只点出**其中一份**漏掉的短语；上一轮把短语补进了自由文本侧，
    结构化侧**照样漏** → 下一轮继续报 → 「同类问题反复出现」。

    ⇒ 真正的根因不是「又漏抄了两个词」，而是
      **词表之间没有任何一致性约束**（结构性漂移 = 必然复发）。

一次性修法（残余 AC 落地）
──────────────────────────
    A. **单一事实源**：`_EXCL_*` 语义族是唯一词表来源，全部路径由它派生；
    B. **超集不变量**：结构化侧词表 ⊇ 自由文本侧词表
       —— 这条**正面封死**官方本轮 finding 那一类（结构化 ⊉ 自由文本）漏判；
    C. **通用模式**：`_EXCL_PATTERNS` 按**构式**覆盖同族任意新表述，
       自由文本侧与结构化侧**共用同一份** → 下一轮换个词再来也能命中；
    D. 既有成员一律保留（只增不改）→ 既有口径零漂移。

本文件做什么
────────────
    把 B（超集不变量）与 A（单一事实源）从「运行时 assert + 专项断言」升级为
    **独立可运行的守卫**：任何人改动词表，只要引入漂移 → 立刻红。

⚠️ 本文件是**本地维护工具**，不随发布产物分发（`.clawhubignore` 已排除
   `scripts/test_*.py`），也不是运行时能力面的一部分。

退出码：0 全部通过 / 1 至少一项失败
"""
import json
import os
import ast
import re
import sys

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(THIS_DIR)
sys.path.insert(0, THIS_DIR)

import plan_designer as PD  # noqa: E402
import premium_calculator as PC  # noqa: E402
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

def _baseline_key(product):
    """基线 key 生成：**产品 id + 名称**（与快照采集脚本同口径）。

    ⚠ 2026-12-11 修正：原实现用「序号|名称」，而快照采集脚本
      （_corpus_snapshot_residual_ad.py）生成的是「产品 id|名称」
      ⇒ 两套 key 体系 ⇒ 基线**一条都匹配不上** ⇒ 7.7 整段误报「漂移」。
      口径铁律：key 必须与采集脚本**逐字同口径**。
    """
    _pid = (product.get("id") or "").strip()
    _pname = (product.get("name") or "").strip()
    return f"{_pid}|{_pname}" if _pid else f"|{_pname}"


PASS = "[PASS]"
FAIL = "[FAIL]"
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(f"  {PASS if ok else FAIL} {name}{(' — ' + detail) if detail else ''}")
    return bool(ok)


def main():
    print("=" * 60)
    print("除外词表 · 结构性漂移守卫（单一事实源 / 超集不变量 / 通用模式）")
    print("=" * 60)
    src = _runtime_source(os.path.join(SKILL_DIR, "scripts"))
    pcsrc = open(os.path.join(SKILL_DIR, "scripts", "premium_calculator.py"),
                 "r", encoding="utf-8").read()

    # ==================================================================
    # ① 单一事实源：语义族存在，且各条路径**引用**它（而非另抄一份）
    # ==================================================================
    print("\nTest 1: 单一事实源")
    families = ("_EXCL_SCOPE_EXTRA_LITERALS = (", "_EXCL_NONPAYMENT_LITERALS =",
                "_EXCL_CATEGORY_EXTRA_LITERALS =", "_EXCL_SUBJECT_EXTRA_LITERALS =",
                "_EXCL_GENERAL_LITERALS = (", "_EXCL_PATTERNS = (")
    check("1.1 全部语义族必须存在", all(f in src for f in families))
    check("1.2 共享「不予给付」词表仍是**唯一**定义（不得二次抄写）",
          src.count("_SHARED_NONPAYMENT_NEGATIONS = (") == 1)
    check("1.3 语义族 ② 必须**引用**共享词表（而非另抄一份）",
          "_EXCL_NONPAYMENT_LITERALS = _SHARED_NONPAYMENT_NEGATIONS" in src)
    struct_block = src.split("_STRUCTURED_NEGATION_TOKENS = (")[1].split("\n)")[0]
    check("1.4 结构化侧必须**引用**各语义族",
          all(k in struct_block for k in ("*_SHARED_EXCLUSION_VOCAB,",
                                          "*_EXCL_SCOPE_EXTRA_LITERALS,",
                                          "*_EXCL_CATEGORY_EXTRA_LITERALS,",
                                          "*_EXCL_SUBJECT_EXTRA_LITERALS,",
                                          "*_EXCL_GENERAL_LITERALS,")))
    check("1.5 自由文本侧必须**引用**共享词表",
          "*_SHARED_NONPAYMENT_NEGATIONS," in src.split("_NEG_MARKERS_BOTH = (")[1])

    # ==================================================================
    # ② 超集不变量（本轮官方 finding 的反面 · 防复发核心）
    # ==================================================================
    print("\nTest 2: 超集不变量")
    missing = sorted(set(PD._NEG_MARKERS) - set(PD._STRUCTURED_NEGATION_TOKENS))
    check("2.1 结构化侧词表 ⊇ 自由文本侧词表", not missing, f"漏词：{missing!r}")
    missing2 = sorted(set(PD._NEG_MARKERS) - set(PD._EXCL_ALL_LITERALS))
    check("2.2 单一事实源 ⊇ 自由文本侧词表", not missing2, f"漏词：{missing2!r}")
    check("2.3 模块级自检必须存在（漂移无法上线）",
          "set(_NEG_MARKERS) <= set(_STRUCTURED_NEGATION_TOKENS)" in src)
    for kw in ("不在承保范围", "不属于承保范围", "不在保障范围", "不予给付",
               "不予赔付", "不予承保", "不含", "不包含", "不包括", "除外"):
        check(f"2.4 结构化侧必须认得「{kw}」", kw in PD._STRUCTURED_NEGATION_TOKENS)

    # ==================================================================
    # ③ 通用模式：按**构式**覆盖 → 未枚举的新表述也命中（终结打补丁）
    # ==================================================================
    print("\nTest 3: 通用模式")
    check("3.1 通用模式必须存在", bool(PD._EXCL_PATTERNS))
    novel_scope = ("不在保险范围", "不属于保障范围", "不在赔付范围",
                   "不在报销范围", "不属于承保范围")
    for t in novel_scope:
        check(f"3.2 结构化侧命中未枚举表述「{t}」",
              PD._structured_text_is_negative(t) is True)
    for t in novel_scope:
        prod = {"key_benefits": [f"CAR-T治疗{t}"], "highlights": ""}
        check(f"3.3 自由文本侧命中未枚举表述「{t}」",
              not PD._medical_treatment_claims(prod))
    # 模式必须**不跨语义子句边界**
    check("3.4 模式不得跨子句边界误伤",
          PD._structured_text_is_negative("不在承保范围。含CAR-T治疗") is True
          and PD._structured_text_is_negative("含CAR-T治疗。保障范围清晰") is False)
    # 存疑表述**不得**被当成肯定授权（宁可压制、不得授权）。
    # ⚠ 注意：存疑表述被判为 negative / ambiguous **两者都压制** → 功能上等价；
    #   但绝不能让它落回 “一致 affirmative”（`payment_status` 不是决定键 →
    #   若不认作否定，该条目会被当成**干净肯定授权** → 更危险）。
    for hedge in ("不能确定是否给付", "不确定是否属于承保范围",
                  "可能无法给付，需以条款为准"):
        prod = {"name": "t",
                "treatment_coverage": {"CAR-T": {"covered": True,
                                                 "payment_status": hedge}},
                "highlights": "含CAR-T治疗"}
        check(f"3.5 存疑表述「{hedge}」不得授权 CAR-T 治疗",
              not PD._medical_treatment_claims(prod),
              f"实际 {PD._medical_treatment_claims(prod)!r}")
    # ⚠ 残余 AC **已知坑**（任务书 §④·1）：**对冲词前置**的存疑表述
    #   （「可能无法给付，需以条款为准」）必须判 **ambiguous**（**不是** negative）
    #   —— 通用模式 ② 会命中「无法给付」，若照单全收 → 把「待核实」说成
    #   「确定不保」；但**存疑仍然压制**（两者都压制 → 安全方向一致）。
    for hedge in ("可能无法给付，需以条款为准", "可能不予给付",
                  "或许无法给付，需以条款为准"):
        check(f"3.6 存疑表述「{hedge}」不得判为 negative（除外）",
              PD._structured_text_is_negative(hedge) is False,
              f"实际 {PD._structured_text_is_negative(hedge)!r}")
        prod = {"name": "t",
                "treatment_coverage": {"CAR-T": {"covered": True,
                                                 "payment_status": hedge}},
                "highlights": "含CAR-T治疗"}
        check(f"3.6 存疑表述「{hedge}」判 ambiguous（不是 negative）",
              PD._structured_value_state({"covered": True,
                                         "payment_status": hedge}) == "ambiguous",
              f"实际 {PD._structured_value_state({'covered': True, 'payment_status': hedge})!r}")
        check(f"3.6 存疑表述「{hedge}」仍须**主动压制**（denies=True）",
              PD._structured_authority_denies(prod, "CAR-T") is True)
        check(f"3.6 存疑表述「{hedge}」不得授权（resolves=False）",
              PD._structured_authority_resolves(prod, "CAR-T") is False)
        check(f"3.6 存疑表述「{hedge}」不得宣称 CAR-T 治疗",
              not PD._medical_treatment_claims(prod),
              f"实际 {PD._medical_treatment_claims(prod)!r}")
        lim = PD._medical_treatment_unverified_limitation(prod)
        check(f"3.6 存疑表述「{hedge}」须产出「待核实」限制说明",
              bool(lim) and "待核实" in str(lim), f"实际 {lim!r}")
    # ⚠ 回归基线：**无对冲词**的确定性除外表述**仍须**判 negative
    check("3.6 回归基线：无对冲词的「无法给付」仍判 negative",
          PD._structured_text_is_negative("无法给付") is True)
    check("3.6 回归基线：无对冲词的「不予给付」仍判 negative",
          PD._structured_text_is_negative("不予给付") is True)

    # ==================================================================
    # ④ 官方 finding 原文场景（端到端 · 不得产出承保宣称）
    # ==================================================================
    print("\nTest 4: 官方残余 AC finding 原文场景")
    for ps in ("不在承保范围", "不属于承保范围"):
        prod = {"name": "测试医疗险",
                "treatment_coverage": {"CAR-T": {"covered": True,
                                                 "payment_status": ps}},
                "highlights": "含CAR-T治疗"}
        check(f"4.1 结构化 payment_status={ps!r} 必须压制",
              PD._structured_authority_denies(prod, "CAR-T") is True)
        check(f"4.2 结构化 payment_status={ps!r} 不得宣称 CAR-T",
              not PD._medical_treatment_claims(prod))
        excl = PD._record_exclusion_keywords(prod)
        check(f"4.3 结构化 payment_status={ps!r} 记录级除外须关联 CAR-T",
              any("CAR-T" in k for k in excl), f"实际 {sorted(excl)!r}")
        # 端到端：不得出现「含CAR-T治疗」
        try:
            kb = PD.derive_medical_key_benefits(prod, [])
            blob = kb if isinstance(kb, str) else str(kb)
        except Exception as e:  # noqa: BLE001
            blob = "__ERR__:%r" % (e,)
        check(f"4.4 端到端不得出现「含CAR-T治疗」（{ps}）",
              "含CAR-T治疗" not in blob, blob[:200])

    # ==================================================================
    # ⑤ 反向回归：不得过度收紧（肯定表述仍可宣称）
    # ==================================================================
    print("\nTest 5: 反向回归（不得过度收紧）")
    for ok_text in ("含CAR-T治疗费用报销", "CAR-T治疗可报销", "CAR-T治疗在承保范围"):
        prod = {"key_benefits": [ok_text], "highlights": ok_text}
        claims = PD._medical_treatment_claims(prod)
        check(f"5.1 肯定表述「{ok_text}」仍可宣称",
              any("CAR-T" in c for c in claims), f"实际 {claims!r}")
    prod = {"name": "t",
            "treatment_coverage": {"CAR-T": {"covered": True,
                                             "payment_status": "给付"}},
            "highlights": "含CAR-T治疗"}
    check("5.2 一致 affirmative 的结构化条目仍可授权",
          any("CAR-T" in c for c in PD._medical_treatment_claims(prod)))
    prod = {"name": "t",
            "treatment_coverage": {"CAR-T": {"covered": True,
                                             "payment_status": "给付"}},
            "highlights": "含CAR-T治疗"}
    check("5.3 明确 affirm 的条目不得被记为记录级除外",
          not any("CAR-T" in k for k in PD._record_exclusion_keywords(prod)),
          f"实际 {sorted(PD._record_exclusion_keywords(prod))!r}")

    # ==================================================================
    # ⑥ 真实语料回归：536 款产品的既有宣称口径不得漂移
    # ==================================================================
    print("\nTest 6: 真实语料回归")
    # ⚠ **golden 基线**：真实语料里“宣称 CAR-T / 质子重离子”的产品集合必须
    #   与整改前**完全一致** —— 既不得新增（过度宣称）也不得减少（过度收紧）。
    #   ⚠ **绝不可**写成「宣称数 = 0」：本库「蓝医保长期医疗险（20年保证续保）」
    #     **合法**宣称「质子重离子+CAR-T全覆盖」（改前 = 1，改后仍 = 1）→
    #     写成 0 会**误报**。→ 采用**无回归**口径。
    _EXPECTED_CLAIMING = {"蓝医保长期医疗险（20年保证续保）"}
    try:
        products = PD.load_products()
        claiming = set()
        for p in products:
            claims = PD._medical_treatment_claims(p)
            hits = [c for c in claims if "CAR-T" in c or "质子重离子" in c]
            if not hits:
                continue
            claiming.add(p.get("name"))
            text = json.dumps(p, ensure_ascii=False)
            check(f"6.1 {p.get('name')} 宣称 {hits} 必须有**明确肯定授权证据**",
                  ("全覆盖" in text) or ("可报销" in text)
                  or ("含CAR-T治疗" in text) or ("含质子重离子治疗" in text),
                  f"实际 {hits!r}")
        check("6.2 宣称 CAR-T/质子重离真的产品集合须与基线**完全一致**"
              "（既不得新增也不得减少）",
              claiming == _EXPECTED_CLAIMING,
              f"实际 {sorted(claiming)!r} ≠ 基线 {sorted(_EXPECTED_CLAIMING)!r}")
        check("6.3 真实语料加载正常", len(products) > 0, f"{len(products)} 款")
        # ⚠ **全量**宣称集合 golden 基线（不只是 CAR-T / 质子重离子）
        #   —— 改前快照（ai 库 · references/products.json · 536 款）：
        #   13 款产品有治疗手段宣称，改后必须**完全一致**（无回归口径）。
        _EXPECTED_CLAIMS_ALL = {
            "中国大地保险无忧e保百万医疗险": ["靶向药"],
            "乳果爱医疗保险（2021版）": ["靶向药"],
            "医保加个人医疗保险（2.0版）": ["靶向药"],
            "太保健康人生医疗保险（2024版A款）": ["靶向药"],
            "安心百万医疗保险": ["靶向药"],
            "尊享e生2025版医疗保险": ["靶向药"],
            # ⚠ 2026-12-11 移除「平安E生保长期医疗」条目：
            #   该条目与**权威改前快照**（_scratch/accept/_baseline_residual_ad_ai.json，
            #   2026-11-26 20:29 采集）矛盾 —— 快照里该产品是
            #   allowed=False / unverified=True / medical_claims=None
            #   ⇒ 它**本就不该**对外宣称靶向药（SDI-4 口径：仅提到、无肯定授权
            #   证据 → unresolved，不得宣称）。
            #   ⇒ 本条基线自 9df4099（11-26）引入起就是**写错的**，
            #   属长期假红（与本次拆分/发版无关），此处按权威快照订正。
            "平安E生平安·百万医（互联网版）": ["靶向药"],
            "紫金财产保险全能百万医疗保险2022": ["靶向药"],
            "蓝医保·长期医疗险（好医好药版）": ["靶向药"],
            "蓝医保长期医疗险（20年保证续保）": ["CAR-T"],
            "都会医好医疗保险计划": ["靶向药"],
            "高粵百万医疗险（太平洋保险）": ["靶向药"],
        }
        actual_all = {}
        for p in products:
            c = sorted(str(x) for x in (PD._medical_treatment_claims(p) or []))
            if c:
                actual_all[p.get("name")] = c
        check("6.4 全量宣称集合须与改前 golden 基线**完全一致**"
              "（既不得新增也不得减少）",
              actual_all == _EXPECTED_CLAIMS_ALL,
              f"实际 {sorted(actual_all)!r}")
        # ⚠ 记录级除外集合同样不得漂移（改前：好医保·长期医疗（20年）· 质子重离子）
        actual_excl = {}
        for p in products:
            e = sorted(str(x) for x in (PD._record_exclusion_keywords(p) or []))
            if e:
                actual_excl[p.get("name")] = e
        check("6.5 记录级除外集合须与改前 golden 基线**完全一致**",
              actual_excl == {"好医保·长期医疗（20年）": ["质子重离子"]},
              f"实际 {sorted(actual_excl)!r}")
    except Exception as e:  # noqa: BLE001
        check(f"6.1 真实语料回归：{e!r}", False)

    # ==================================================================
    # ⑦ 残余 AD 漂移守卫（2026-11-26 公开复扫 · ai v2.4.46 / china v2.4.43）
    #    官方 finding：类别级重疾路径未消费共享除外词表（scope 家族）
    #    官方 remediation：Derive … from one normalized vocabulary and shared
    #    semantic patterns / Require validated coverage evidence /
    #    Treat unresolved exclusions or conflicting evidence as unverified /
    #    Suppress affirmative claims on every output surface /
    #    Propagate an explicit unverified limitation to the final plan.
    # ==================================================================
    print("\nTest 7: 残余 AD 漂移守卫"
          "（CRX 路径共享词表派生 · 通用模式接入 · 三面压制 · 语料无回归）")

    # ── ⑦.1 单一事实源：两条 CRX 路径必须**引用**共享语义族 ──────────
    check("7.1 共享语义族别名必须存在（两库同口径）",
          all(k in src for k in ("_EXCL_SCOPE_LITERALS = (",
                                 "_EXCL_CATEGORY_LITERALS = (",
                                 "_EXCL_SUBJECT_LITERALS = (")))
    _subj_block = src.split("_CRX_EXCLUSION_MARKERS = (")[1].split("\n)")[0]
    _ci_block = src.split("_CRX_CI_EXCLUSION_MARKERS = (")[1].split("\n)")[0]
    check("7.1 主体级路径必须**引用**范围级语义族",
          "*_EXCL_SCOPE_LITERALS," in _subj_block, f"实际 {_subj_block[:100]!r}")
    check("7.1 类别级路径必须**引用**范围级语义族（残余 AD 核心）",
          "*_EXCL_SCOPE_LITERALS," in _ci_block, f"实际 {_ci_block[:100]!r}")
    check("7.1 两条 CRX 路径必须**引用**主体级语义族",
          "*_SHARED_EXCLUSION_SUBJECT," in _subj_block
          and "*_SHARED_EXCLUSION_SUBJECT," in _ci_block)
    check("7.1 主体级路径必须**引用**类别级语义族",
          "*_EXCL_CATEGORY_LITERALS," in _subj_block)
    check("7.1 类别级路径必须**引用**类别级共享族（残余 AB 同源）",
          "*_SHARED_EXCLUSION_CATEGORY," in _ci_block)
    check("7.1 两条 CRX 路径必须**引用**不予给付级语义族",
          "*_EXCL_NONPAYMENT_LITERALS," in _subj_block
          and "*_EXCL_NONPAYMENT_LITERALS," in _ci_block)
    # ⚠ **不得**再出现「另抄一份」的局部词表
    check("7.1 主体级路径不得**另抄**范围族（必须引用共享族）",
          '"不在承保范围"' not in _subj_block and '"不属于承保范围"' not in _subj_block)
    check("7.1 类别级路径不得**另抄**范围族（必须引用共享族）",
          '"不在承保范围"' not in _ci_block and '"不属于承保范围"' not in _ci_block)

    # ── ⑦.2 超集不变量（三条 · 双向）────────────────────────────────
    _vocab = set(PD._SHARED_EXCLUSION_VOCAB)
    check("7.2 超集不变量：单一事实源 ⊇ 自由文本侧词表",
          set(PD._NEG_MARKERS) <= set(PD._EXCL_ALL_LITERALS),
          f"漏词：{sorted(set(PD._NEG_MARKERS) - set(PD._EXCL_ALL_LITERALS))!r}")
    check("7.2 超集不变量：主体级路径 ⊇ 共享归一化除外词表",
          _vocab <= set(PD._CRX_EXCLUSION_MARKERS),
          f"漏词：{sorted(_vocab - set(PD._CRX_EXCLUSION_MARKERS))!r}")
    check("7.2 超集不变量：类别级路径 ⊇ 共享归一化除外词表",
          _vocab <= set(PD._CRX_CI_EXCLUSION_MARKERS),
          f"漏词：{sorted(_vocab - set(PD._CRX_CI_EXCLUSION_MARKERS))!r}")
    for kw in ("不在承保范围", "不属于承保范围"):
        check(f"7.2 两条 CRX 路径都必须认得「{kw}」",
              kw in PD._CRX_EXCLUSION_MARKERS
              and kw in PD._CRX_CI_EXCLUSION_MARKERS)

    # ── ⑦.3 两条 CRX 路径必须消费**同一份** `_EXCL_PATTERNS` ─────────
    check("7.3 通用模式必须存在且非空", bool(PD._EXCL_PATTERNS))
    check("7.3 源码级：CRX 路径必须消费通用模式",
          "_crx_pattern_marker_hits(" in src
          and "_EXCL_PATTERNS" in src.split("def _crx_pattern_marker_hits(")[1][:900])
    check("7.3 源码级：通用模式命中必须按**等价字面标记**参与判定",
          "_CRX_PATTERN_EQUIV_MARKER" in src)
    # 未枚举的新表述（下一轮官方换词也能命中）
    # ⚠ **主体级路径**验「轻症」主体；**类别级路径**验「重疾 / 重大疾病」类别
    #   （两条路径的**主体**不同 → 不得交叉断言）
    check("7.3 未枚举表述「轻症不在任何承保范围」须被主体级路径命中",
          PD._crx_clause_excludes_subject("轻症不在任何承保范围", "轻症") is True,
          f"实际 {PD._crx_clause_excludes_subject('轻症不在任何承保范围', '轻症')!r}")
    check("7.3 未枚举表述「重大疾病不在任何承保范围」须被类别级路径命中",
          PD._crx_clause_excludes_ci_category("重大疾病不在任何承保范围") is True,
          f"实际 {PD._crx_clause_excludes_ci_category('重大疾病不在任何承保范围')!r}")
    check("7.3 未枚举表述「轻症不得给付」须被主体级路径命中",
          PD._crx_clause_excludes_subject("轻症不得给付", "轻症") is True,
          f"实际 {PD._crx_clause_excludes_subject('轻症不得给付', '轻症')!r}")
    check("7.3 未枚举表述「重大疾病不得给付」须被类别级路径命中",
          PD._crx_clause_excludes_ci_category("重大疾病不得给付") is True,
          f"实际 {PD._crx_clause_excludes_ci_category('重大疾病不得给付')!r}")

    # ── ⑦.4 官方 finding 原文场景（记录级 + 三面压制 + 显式 limitation）─
    for _cl in ("轻症不在承保范围", "不在承保范围轻症", "轻症不属于承保范围"):
        _prod = {"name": "官方场景", "highlights": "120种重疾，含轻症保障",
                 "notes": _cl}
        _st = PD._crx_ci_claim_state(_prod)
        check(f"7.4 官方场景「{_cl}」：记录级轻症除外必须命中",
              PD._crx_record_mild_excluded(_prod) is True)
        check(f"7.4 官方场景「{_cl}」：共享状态不得 allowed=True",
              _st.get("allowed") is not True, f"实际 {_st!r}")
        check(f"7.4 官方场景「{_cl}」：必须给出非空显式 limitation",
              isinstance(_st.get("limitation"), dict) and bool(_st.get("limitation")),
              f"实际 {_st.get('limitation')!r}")
        check(f"7.4 官方场景「{_cl}」：benefits 面必须压制",
              PD._crx_key_benefits(_prod, 500000, "standard") == "")
        check(f"7.4 官方场景「{_cl}」：features 面必须压制",
              "待核实" in (PD._crx_feature(_prod) or ""))
    for _cl in ("重大疾病不在承保范围", "不在承保范围重大疾病",
                "重大疾病不属于承保范围"):
        _prod = {"name": "官方场景", "highlights": "120种重疾，含轻症保障",
                 "notes": _cl}
        _st = PD._crx_ci_claim_state(_prod)
        check(f"7.4 官方场景「{_cl}」：记录级类别级除外必须命中",
              PD._crx_record_ci_category_excluded(_prod) is True)
        check(f"7.4 官方场景「{_cl}」：共享状态不得 allowed=True",
              _st.get("allowed") is not True, f"实际 {_st!r}")
        check(f"7.4 官方场景「{_cl}」：必须给出非空显式 limitation",
              isinstance(_st.get("limitation"), dict) and bool(_st.get("limitation")),
              f"实际 {_st.get('limitation')!r}")

    # ── ⑦.5 反向回归（不得过度收紧）────────────────────────────────
    _ok = {"name": "对照", "highlights": "120种重疾，含轻症保障", "notes": ""}
    _ok_state = PD._crx_ci_claim_state(_ok)
    check("7.5 反向回归：无除外时状态必须 allowed=True",
          _ok_state.get("allowed") is True, f"实际 {_ok_state!r}")
    check("7.5 反向回归：无除外时必须保留轻症宣称",
          "120种重疾+轻症保障" in (PD._crx_key_benefits(_ok, 500000, "standard") or ""),
          f"实际 {PD._crx_key_benefits(_ok, 500000, 'standard')!r}")
    for _benign in ("轻症赔付比例25%", "40种轻症赔20%x6次",
                    "被保险人轻症/重症豁免"):
        check(f"7.5 反向回归：不得误伤「{_benign}」",
              PD._crx_clause_excludes_subject(_benign, "轻症") is False)
    check("7.5 反向回归：「续保不保证」不得被当成类别级重疾除外",
          PD._crx_clause_excludes_ci_category("续保不保证") is False)
    check("7.5 反向回归：「等待期为90天，未满期内轻重疾病不赔付」不得被当成类别级除外",
          PD._crx_clause_excludes_ci_category("等待期为90天，未满期内轻重疾病不赔付") is False)

    # ── ⑦.6 存疑表述 → ambiguous（**不是** negative）且**仍然压制** ────
    for _hedge in ("轻症可能不在承保范围", "重大疾病可能不在承保范围"):
        _prod = {"name": "存疑", "highlights": "120种重疾，含轻症保障",
                 "notes": _hedge}
        _st = PD._crx_ci_claim_state(_prod)
        check(f"7.6 存疑「{_hedge}」不得算「确定除外」（excluded=False）",
              _st.get("excluded") is False, f"实际 {_st!r}")
        check(f"7.6 存疑「{_hedge}」必须判 unverified",
              _st.get("unverified") is True, f"实际 {_st!r}")
        check(f"7.6 存疑「{_hedge}」**仍然压制**肯定宣称",
              _st.get("allowed") is False, f"实际 {_st!r}")
        check(f"7.6 存疑「{_hedge}」须产出非空限制说明",
              isinstance(_st.get("limitation"), dict) and bool(_st.get("limitation")),
              f"实际 {_st.get('limitation')!r}")
    check("7.6 源码级：存疑对冲词词表必须存在（两库同口径）",
          "_EXCL_HEDGE_PREFIXES = (" in src and "_EXCL_HEDGE_LOOKBACK =" in src)

    # ── ⑦.7 真实语料**无回归**（自洽性守卫 · 恒定有效）───────────────
    # ⚠ **绝不可**写成「宣称数 = 0」：本库**合法**存在带治疗/责任宣称的���品
    #   （例：china 库「蓝医保长期医疗险（20年保证续保）」合法宣称
    #   「质子重离子+CAR-T全覆盖」；重疾库亦有 384 款产品合法宣称
    #   「N种重疾+轻症保障」）→ 写成 0 会**误报**。
    #   ⇒ 采用**无回归**口径：① 宣称集合**不得**与改前基线不一致；
    #     ② 每一款宣称的产品**必须**有明确肯定授权证据（不得有除外证据）。
    _SNAP_DIR_MARK = "_scratch/accept"
    _snap = None
    _probe = SKILL_DIR
    for _i in range(6):
        _probe = os.path.dirname(_probe)
        _cand = os.path.join(_probe, _SNAP_DIR_MARK,
                              "_baseline_residual_ad_%s.json"
                              % ("ai" if SKILL_DIR.endswith("ai-insurance-advisor")
                                 else "china"))
        if os.path.exists(_cand):
            _snap = _cand
            break
    try:
        products = PD.load_products()
        check("7.7 真实语料加载正常", len(products) > 0, f"{len(products)} 款")
        # ⚠ 2026-11-27（残余 AE-2）：7.7 的口径由「与改前基线**完全一致**」
        #   改为**行为不变式**（任务书 §⑤·2 · §⑥.5）：
        #   ① **重疾险产品**（type==重疾险）的宣称集合与基线**完全一致**
        #      → 168 款真实重疾宣称**零丢失**（不得过度收紧）；
        #   ② **非重疾险且记录里提到重疾**的产品 → 宣称集合与基线**完全一致**
        #      → 不得过度收紧（如医疗险合法提及「重疾医疗」）；
        #   ③ **非重疾险且记录里完全不提重疾**的产品 → **不得**出现重疾宣称
        #      → 改前的**凭空宣称**必须消失（AE-2 根因被正确修复的结果）。
        #   ⚠ **绝不可**写成「宣称数 = 0」：本库**合法**存在带治疗/责任宣称的
        #     产品（例：医疗险合法宣称「质子重离子+CAR-T全覆盖」）→ 写成 0 会误报。
        #   ⇒ 断言按**产品分组**逐条比对，**不**依赖「全部一致」这一会误报的写法。
        _before = None
        if _snap:
            _before = json.load(open(_snap, encoding="utf-8"))["rows"]
        _now = {}
        _grp = {}
        # ⚠ key 口径改为「产品 id + 名称」后，反查产品**不能再用序号**
        #   （id 是字符串，int() 会抛 ValueError）⇒ 建 id → 产品 映射。
        _by_id = {}
        for _p in products:
            _pid = (str(_p.get("id") or "")).strip()
            if _pid:
                _by_id[_pid] = _p
        for _i, _p in enumerate(products):
            # ⚠ key 与快照**同格式**（产品 id + 名称 · 名称可能重复）
            #   口径铁律：与快照采集脚本**逐字同口径**（产品 id + 名字）
            _k = _baseline_key(_p)
            _txt = "".join(PD._product_text_leaves(_p))
            if _p.get("type") == "重疾险":
                _g = "ci"                      # 重疾险 → 真实重疾宣称面
            elif "重疾" in _txt or "重大疾病" in _txt:
                _g = "nonci_wd"                # 非重疾险但记录**确实**提到重疾
            else:
                _g = "nonci_novd"              # 非重疾险且记录**完全不提**重疾
            _grp[_k] = _g
            _now[_k] = {
                "disease_claim": PD._crx_disease_claim(_p),
                "key_benefits_standard": PD._crx_key_benefits(_p, 500000, "standard"),
                "feature": PD._crx_feature(_p),
            }
        _cnt = {g: len([k for k in _grp if _grp[k] == g])
                for g in ("ci", "nonci_wd", "nonci_novd")}
        # ① / ② **行为不变式**（2026-11-28 残余 AF-3 口径修订）
        #
        # ⚠ 官方 SDI-4 残余 AF-3（ai AF-S2 / china AF-S2'）remediation 原文：
        #     「Exclude product names, type labels, and unrelated metadata from
        #       affirmative evidence.」
        #   ⇒ 重疾肯定证据**只**取自**承保语义**字段 → 身份字段（name / type /
        #     subtype / id / company / tags / category）**唯一**提供重疾肯定证据的
        #     产品，其重疾宣称**必须**被压制（官方口径：未验证 → 不宣称）。
        #   ⇒ 「与改前基线**完全一致**」对**该子集**不再成立 → 本节改为
        #     **精确的行为不变式**（仍然逐条比对基线，**不**放宽断言）：
        #       ① **承保语义**证据子集 → 与基线**逐条完全一致**（零漂移）；
        #       ② **身份字段唯一**证据子集 → 重疾宣称**必须**被压制；
        #       ③ 与基线的差异集合 **必须⊆** ② 的集合（**无其它漂移**）。
        #   ⚠ 改前快照文件（`_baseline_residual_ad_*.json`）**不改动**。
        if _before is not None:

            def _ci_aff_in(_texts):
                for _t in _texts:
                    if not isinstance(_t, str) or not _t.strip():
                        continue
                    if not any(_tok in _t for _tok in PD._CRX_CI_CATEGORY_TOKENS):
                        continue
                    for _cl in PD._split_clauses(_t):
                        if PD._crx_ci_clause_is_affirmative(_cl):
                            return True
                return False

            def _identity_only_ci_evidence(_p):
                """该产品的重疾肯定证据**只**来自身份 / 元数据字段 → True"""
                if _ci_aff_in(PD._product_coverage_text_leaves(_p)):
                    return False
                return _ci_aff_in(PD._product_text_leaves(_p))

            _ident_only = {}
            for _i, _p in enumerate(products):
                _k = _baseline_key(_p)
                _ident_only[_k] = _identity_only_ci_evidence(_p)

            for _g, _label in (("ci", "重疾险产品"),
                               ("nonci_wd", "非重疾险·记录提到重疾的产品")):
                _keys = [k for k in _grp if _grp[k] == _g]
                _keep = [k for k in _keys if not _ident_only.get(k)]
                _supp = [k for k in _keys if _ident_only.get(k)]
                for _fld in ("disease_claim", "key_benefits_standard", "feature"):
                    # ① **承保语义**证据子集 → 与基线**逐条完全一致**（零漂移）
                    _b = {k: _before.get(k, {}).get(_fld) for k in _keep}
                    _n = {k: _now[k].get(_fld) for k in _keep}
                    _diff = [k for k in _keep if _b.get(k) != _n.get(k)]
                    check(f"7.7 {_label}「{_fld}」·**承保语义证据**子集"
                          "须与基线**完全一致**（行为不变式 · 不得写成「宣称数 = 0」）",
                          not _diff,
                          f"该子集 {len(_keep)} 款 · 差异 {len(_diff)} 条：{_diff[:5]!r}")
                    # ③ 与基线的差异集合 **必须⊆** 身份字段唯一证据子集
                    _all_diff = [k for k in _keys
                                 if _before.get(k, {}).get(_fld) != _now[k].get(_fld)]
                    _extra = [k for k in _all_diff if k not in set(_supp)]
                    check(f"7.7 {_label}「{_fld}」· 与基线的差异集合"
                          "必须**落在**「身份字段唯一证据」子集内（无其它漂移）",
                          not _extra,
                          f"该组 {_cnt[_g]} 款 · 差异 {len(_all_diff)} 条 · "
                          f"越界 {len(_extra)} 条：{_extra[:5]!r}")
                # ② **身份字段唯一**证据子集 → 重疾宣称**必须**被压制
                _bad = []
                for _k in _supp:
                    if _now[_k].get("key_benefits_standard"):
                        _bad.append((_k, "key_benefits_standard"))
                    if "确诊即赔付" in (_now[_k].get("feature") or ""):
                        _bad.append((_k, "feature"))
                check(f"7.7 {_label}·**身份字段唯一**证据子集的重疾宣称"
                      "必须被压制（官方 AF-3：name / type 不得作肯定证据）",
                      not _bad,
                      f"该子集 {len(_supp)} 款 · 未压制 {len(_bad)} 条：{_bad[:5]!r}")
        else:
            check("7.7 改前快照缺失 → 跳过逐条对照（自洽性守卫仍生效）", True,
                  f"未找到 {_SNAP_DIR_MARK}/_baseline_residual_ad_*.json")
        # ③ 非重疾险且记录**完全不提**重疾 → **不得**出现任何重疾宣称
        _bad = []
        for _k, _g in _grp.items():
            if _g != "nonci_novd":
                continue
            _p = _by_id.get(_k.split("|", 1)[0], {})
            if _now[_k].get("key_benefits_standard"):
                _bad.append((_p.get("name"), "key_benefits"))
            if _now[_k].get("disease_claim"):
                _bad.append((_p.get("name"), "disease_claim"))
            if "确诊即赔付" in (_now[_k].get("feature") or ""):
                _bad.append((_p.get("name"), "feature"))
        check("7.7 非重疾险且记录**完全不提**重疾的产品"
              "**不得**出现重疾宣称（行为不变式 · 不得写成「宣称数 = 0」）",
              not _bad,
              f"该组 {_cnt['nonci_novd']} 款 · 异常 {len(_bad)} 条：{_bad[:5]!r}")
        # ② 每一款宣称的产品**必须**有肯定授权证据（不得有除外证据）
        _bad = []
        for _p in products:
            _c = PD._crx_disease_claim(_p)
            if not _c:
                continue
            _st = PD._crx_ci_claim_state(_p)
            if not _st.get("allowed"):
                _bad.append(_p.get("name"))
            else:
                _hl = _p.get("highlights")
                _hl = _hl if isinstance(_hl, str) else ""
                if "轻症" not in _hl:
                    _bad.append(_p.get("name"))
        check("7.7 宣称轻症/重疾的产品必须**有肯定授权证据且无除外证据**"
              "（无回归口径 · 不得写成「宣称数 = 0」）",
              not _bad, f"异常产品={_bad[:8]!r}（共 {len(_bad)} 款）")
    except Exception as e:  # noqa: BLE001
        check(f"7.7 真实语料无回归：{e!r}", False)

    # ==================================================================
    # ⑧ 残余 AE 漂移守卫（2026-11-27 · 4 类根因 · 行为不变式口径）
    #
    # 官方 finding（两库均复现 · ai v2.4.48 / china v2.4.45 · SDI-4 · MEDIUM）：
    #   AE-1 结构化**嵌套**除外证据被漏扫 → 产出肯定治疗宣称
    #   AE-2 「没检测到问题」被当成「已验证承保」（absence ⇒ validated）
    #   AE-3 `coverage_year` 入参被吞 → 筛选与报价都无效果
    #   AE-4 类别级除外漏掉「不涵盖 / 不覆盖 / 不纳入」→ 仍产出肯定宣称
    #
    # ⚠ **断言口径铁律**：本节一律写成**行为不变式**
    #   （「必须判 contradictory」「不得 validated」「产品集必须单调收缩」
    #     「重疾险宣称集合与基线完全一致」…），
    #   **不得**写成「宣称数 = 0」（本库**合法**存在带治疗/责任宣称的产品
    #   —— 例：医疗险合法宣称「质子重离子+CAR-T全覆盖」）→ 写成 0 会**误报**。
    #   上一轮踩过这个坑（见任务书 §⑤·2）。
    # ==================================================================
    print("\nTest 8: 残余 AE 漂移守卫"
          "（嵌套除外下钻 · 肯定证据闸门 · coverage_year 接线 · 类别级作用域）")

    # ── ⑧.1 AE-1：嵌套结构化除外证据必须被判 contradictory + 主动压制 ──
    _AE1_NESTED = [
        ("嵌套 dict（payment.status）",
         {"treatment": "CAR-T", "covered": True,
          "payment": {"status": "不予给付"}}),
        ("list-of-dict（items[].status）",
         {"treatment": "CAR-T", "covered": True,
          "items": [{"status": "不在承保范围"}]}),
        ("嵌套 dict（coverage.status）",
         {"treatment": "CAR-T", "covered": True,
          "coverage": {"status": "不在承保范围"}}),
    ]
    for _label, _entry in _AE1_NESTED:
        _st = PD._structured_value_state(_entry)
        check(f"8.1 AE-1 {_label} 里的除外证据 → 必须判 contradictory（不得 affirmative）",
              _st == "contradictory", f"实际 {_st!r}")
        _prod = {"name": "AE1 嵌套除外测试险",
                 "treatment_coverage": {"CAR-T": _entry},
                 "key_benefits": ["含CAR-T治疗费用报销"]}
        check(f"8.1 AE-1 {_label} 里的除外证据 → 必须 denies=True（主动压制）",
              PD._structured_authority_denies(_prod, "CAR-T") is True,
              f"实际 {PD._structured_authority_denies(_prod, 'CAR-T')!r}")
        check(f"8.1 AE-1 {_label} 里的除外证据 → 不得授权该治疗手段（resolves=False）",
              PD._structured_authority_resolves(_prod, "CAR-T") is False,
              f"实际 {PD._structured_authority_resolves(_prod, 'CAR-T')!r}")
        check(f"8.1 AE-1 {_label} 里的除外证据 → 不得对外宣称该治疗手段",
              not PD._medical_treatment_claims(_prod),
              f"实际 {PD._medical_treatment_claims(_prod)!r}")
    # 反向回归（防过度收紧）：**正向**字符串不得被递归误判为否定
    _AE1_FLAT_POS = {"treatment": "CAR-T", "covered": True,
                     "payment_status": "已承保"}
    check("8.1 AE-1 反向回归 · 扁平正向「已承保」→ 必须仍判 affirmative",
          PD._structured_value_state(_AE1_FLAT_POS) == "affirmative",
          f"实际 {PD._structured_value_state(_AE1_FLAT_POS)!r}")
    _AE1_FLAT_NEG = {"treatment": "CAR-T", "covered": True,
                     "payment_status": "不在承保范围"}
    check("8.1 AE-1 反向回归 · 扁平除外「不在承保范围」→ 必须仍被压制",
          PD._structured_value_state(_AE1_FLAT_NEG) != "affirmative",
          f"实际 {PD._structured_value_state(_AE1_FLAT_NEG)!r}")

    # ── ⑧.2 AE-2：「没检测到问题」不得被当成「已验证承保」────────────
    _AE2_NEG = [
        ("空证据记录", {"name": "AE2 空证据测试险"}),
        ("「重疾保障待核实」记录",
         {"name": "AE2 待核实测试险", "highlights": "重疾保障待核实"}),
        ("「重疾保障待核实」记录（其它字段）",
         {"name": "AE2 待核实测试险2", "notes": "重疾保障待核实"}),
    ]
    for _label, _prod in _AE2_NEG:
        _st = PD._crx_ci_claim_state(_prod)
        check(f"8.2 AE-2 {_label} → 不得判 validated=True",
              _st.get("validated") is not True, f"实际 {_st!r}")
        check(f"8.2 AE-2 {_label} → 必须判 unverified=True",
              _st.get("unverified") is True, f"实际 {_st!r}")
        check(f"8.2 AE-2 {_label} → 必须产出**非空**显式 limitation",
              bool(_st.get("limitation")), f"实际 {_st.get('limitation')!r}")
        check(f"8.2 AE-2 {_label} → benefits 面不得产出肯定卖点",
              PD._crx_key_benefits(_prod, 500000, "standard") == "",
              f"实际 {PD._crx_key_benefits(_prod, 500000, 'standard')!r}")
        check(f"8.2 AE-2 {_label} → premium 面不得产出肯定卖点",
              PD._crx_key_benefits(_prod, 500000, "premium") == "",
              f"实际 {PD._crx_key_benefits(_prod, 500000, 'premium')!r}")
        check(f"8.2 AE-2 {_label} → features 面不得产出肯定宣称",
              "确诊即赔付" not in (PD._crx_feature(_prod) or ""),
              f"实际 {PD._crx_feature(_prod)!r}")
    # 反向回归（防过度收紧）：**明确肯定证据**的记录必须仍可宣称
    _AE2_OK = {"name": "AE2 明确肯定证据测试险",
               "highlights": "重疾保障，确诊即赔付",
               "coverage_items": [{"treatment": "重大疾病", "covered": True}]}
    check("8.2 AE-2 反向回归 · 明确肯定证据 → 必须仍判 validated=True",
          PD._crx_ci_claim_state(_AE2_OK).get("validated") is True,
          f"实际 {PD._crx_ci_claim_state(_AE2_OK)!r}")
    check("8.2 AE-2 反向回归 · 明确肯定证据 → 必须仍产出肯定卖点",
          bool(PD._crx_key_benefits(_AE2_OK, 500000, "standard")),
          f"实际 {PD._crx_key_benefits(_AE2_OK, 500000, 'standard')!r}")

    # ── ⑧.3 AE-3：coverage_year 必须在**筛选**与**报价**上可观测地生效 ──
    _AE3_TYPE = "定期寿险"      # 该类型有可验证的年限分档（20/25/30/35 年）
    _AE3_SETS = {}
    for _y in (None, 10, 25, 35):
        try:
            _r = PC.calculate_all_premiums(35, "男", 500000,
                                          product_types=[_AE3_TYPE],
                                          coverage_year=_y)
            _AE3_SETS[_y] = set(k for k in _r if k != "_meta")
        except Exception as e:  # noqa: BLE001
            _AE3_SETS[_y] = set()
            check(f"8.3 AE-3 coverage_year={_y!r} 报价调用异常", False,
                  f"{type(e).__name__}: {e}")
    _AE3_SIZES = "None={0} 10年={1} 25年={2} 35年={3}".format(
        len(_AE3_SETS.get(None, ())), len(_AE3_SETS.get(10, ())),
        len(_AE3_SETS.get(25, ())), len(_AE3_SETS.get(35, ())))
    check("8.3 AE-3 不同 coverage_year → 返回产品集必须**不同**（筛选可观测生效）",
          len({frozenset(s) for s in _AE3_SETS.values()}) >= 3,
          f"各期限产品集规模：{_AE3_SIZES}")
    check("8.3 AE-3 期限要求越严 → 产品集必须**单调收缩**（筛选真的在筛）",
          _AE3_SETS.get(35, set()) < _AE3_SETS.get(25, set())
          < _AE3_SETS.get(10, set()) <= _AE3_SETS.get(None, set()),
          _AE3_SIZES)
    # 报价侧可观测：_meta 必须如实披露被排除数量 + 「保费未按期限加权」口径
    try:
        _r25 = PC.calculate_all_premiums(35, "男", 500000,
                                         product_types=[_AE3_TYPE],
                                         coverage_year=25)
        _meta = _r25.get("_meta") or {}
        check("8.3 AE-3 报价 _meta 必须如实披露 coverage_year 生效结果",
              _meta.get("coverage_year") == 25
              and isinstance(_meta.get("coverage_year_filtered_out"), int)
              and _meta["coverage_year_filtered_out"] > 0,
              f"实际 coverage_year={_meta.get('coverage_year')!r} "
              f"filtered_out={_meta.get('coverage_year_filtered_out')!r}")
        check("8.3 AE-3 报价 _meta 必须如实披露「保费未按保障期限加权」的口径",
              any("未按保障期限加权" in str(d)
                  for d in (_meta.get("disclaimers") or [])),
              f"实际 disclaimers={_meta.get('disclaimers')!r}")
    except Exception as e:  # noqa: BLE001
        check("8.3 AE-3 报价 _meta 披露检查异常", False, f"{type(e).__name__}: {e}")
    # 非法 coverage_year → **显式拒绝**（不得静默忽略）
    for _bad in (0, -1, "5", 2.5, True):
        _rejected = False
        try:
            PC.calculate_all_premiums(35, "男", 500000,
                                      product_types=[_AE3_TYPE],
                                      coverage_year=_bad)
        except Exception:  # noqa: BLE001
            _rejected = True
        check(f"8.3 AE-3 非法 coverage_year={_bad!r} → 必须**显式拒绝**",
              _rejected, "未抛异常（静默忽略了非法入参）")
    # 筛不出任何产品 → **显式错误**（不得返回空列表假装成功）
    _no_match_rejected = False
    try:
        _r = PC.calculate_all_premiums(35, "男", 500000,
                                       product_types=[_AE3_TYPE],
                                       coverage_year=100)
        _no_match_rejected = False      # 返回了「成功」结构 → 假装成功
    except Exception:  # noqa: BLE001
        _no_match_rejected = True
    check("8.3 AE-3 给定期限却筛不出任何产品 → 必须**显式报错**（不得假装成功）",
          _no_match_rejected, "既未报错也未返回错误结构")
    # 单产品报价侧：coverage_year 不得再是「声明了但不用」的参数
    try:
        _short = None
        for _p in PC.load_products():
            if _p.get("type") == _AE3_TYPE and not PC._product_meets_coverage_year(
                    _p, 35, 35):
                _short = _p
                break
        if _short is not None:
            _rejected = False
            try:
                PC.calculate_premium(_short, 35, "男", 500000, "年交",
                                     coverage_year=35)
            except Exception:  # noqa: BLE001
                _rejected = True
            check("8.3 AE-3 calculate_premium 的 coverage_year 必须**真正生效**"
                  "（期限不足须拒绝）", _rejected,
                  f"产品={_short.get('name')!r}")
        else:
            check("8.3 AE-3 calculate_premium 的 coverage_year 必须**真正生效**"
                  "（期限不足须拒绝）", False, "未找到期限不足的样本产品")
    except Exception as e:  # noqa: BLE001
        check("8.3 AE-3 单产品报价检查异常", False, f"{type(e).__name__}: {e}")

    # ── ⑧.4 AE-4：类别级除外必须命中「不涵盖重大疾病保障」，且不得命中
    #         「不覆盖核爆炸导致的疾病」（主体作用域判别）────────────────
    _AE4_CAT = {"name": "AE4 类别级除外测试险",
                "highlights": "120种重疾，含轻症保障",
                "coverage_description": "不涵盖重大疾病保障"}
    _st = PD._crx_ci_claim_state(_AE4_CAT)
    check("8.4 AE-4 「不涵盖重大疾病保障」→ 必须判**类别级除外**（excluded=True）",
          _st.get("excluded") is True, f"实际 {_st!r}")
    check("8.4 AE-4 「不涵盖重大疾病保障」→ 不得 allowed=True",
          _st.get("allowed") is not True, f"实际 {_st!r}")
    check("8.4 AE-4 「不涵盖重大疾病保障」→ 必须产出**非空**显式 limitation",
          bool(_st.get("limitation")), f"实际 {_st.get('limitation')!r}")
    check("8.4 AE-4 「不涵盖重大疾病保障」→ benefits 面不得产出肯定卖点",
          PD._crx_key_benefits(_AE4_CAT, 500000, "standard") == "",
          f"实际 {PD._crx_key_benefits(_AE4_CAT, 500000, 'standard')!r}")
    check("8.4 AE-4 条款级：「不涵盖重大疾病保障」→ 必须判类别级除外",
          PD._crx_clause_excludes_ci_category("不涵盖重大疾病保障") is True)
    # 主体作用域对照：**特定病因**除外**不得**当成类别级除外
    for _other in ("本产品不覆盖核爆炸导致的疾病", "不覆盖核爆炸导致的疾病",
                   "不涵盖因酗酒导致的疾病"):
        check(f"8.4 AE-4 对照组「{_other}」→ **不得**判类别级除外",
              PD._crx_clause_excludes_ci_category(_other) is False,
              f"实际 {PD._crx_clause_excludes_ci_category(_other)!r}")
    _AE4_OTHER = {"name": "AE4 他对象除外测试险",
                   "highlights": "120种重疾，含轻症保障",
                   "coverage_description": "本产品不覆盖核爆炸导致的疾病"}
    _sto = PD._crx_ci_claim_state(_AE4_OTHER)
    check("8.4 AE-4 对照组「不覆盖核爆炸导致的疾病」→ 不得判 excluded=True",
          _sto.get("excluded") is False, f"实际 {_sto!r}")
    check("8.4 AE-4 对照组「不覆盖核爆炸导致的疾病」→ 不得**过度收紧**"
          "（allowed 须仍为 True）",
          _sto.get("allowed") is True, f"实际 {_sto!r}")
    # 既有共享族口径零漂移
    for _cl in ("不含重大疾病保障", "重大疾病不在承保范围",
                "重疾不保但含身故保障"):
        check(f"8.4 AE-4 既有共享族口径零漂移：「{_cl}」→ 必须仍判类别级除外",
              PD._crx_clause_excludes_ci_category(_cl) is True,
              f"实际 {PD._crx_clause_excludes_ci_category(_cl)!r}")

    # ── ⑧.5 源码级结构性守卫（把「类」锁死 · 防止复发）──────────────
    #   单一事实源：否定 / 存疑 / 肯定判定**必须**走既有共享 helper，
    #   **不得**新造独立词表（官方每轮复扫只点「其中一份漏掉的短语」）。
    check("8.5 源码级：AE-1 必须走**递归**共享 helper（_structured_subtree_has_text）",
          "_structured_subtree_has_text" in src
          and src.count("_structured_subtree_has_text(") >= 4)
    check("8.5 源码级：AE-2 肯定证据闸门（_crx_ci_affirmative_evidence）必须存在"
          "并被共享状态消费",
          "_crx_ci_affirmative_evidence" in src
          and "has_evidence = _crx_ci_affirmative_evidence(product)" in src)
    check("8.5 源码级：AE-2 validated 必须**依赖**肯定证据（不得再是 absence 口径）",
          "validated = bool(not excluded and not unverified and has_evidence)" in src)
    check("8.5 源码级：AE-4 主体作用域判别 helper（_crx_ci_subject_scope_ok）必须存在",
          "_crx_ci_subject_scope_ok" in src)
    check("8.5 源码级：AE-3 coverage_year 校验 helper 必须存在（_validate_coverage_year）",
          "_validate_coverage_year" in pcsrc
          and "CoverageYearError" in pcsrc)

    # ==================================================================
    # ⑨ 残余 AF 漂移守卫（2026-11-28 公开复扫 · 5 类根因 · 行为不变式口径）
    #
    # 官方 finding（两库均复现 · ai v2.4.49 / china v2.4.46 · LP1 + SDI-4）：
    #   AF-1 LP1   `premium_calculator.py` 出现网络能力 token → 判成 network 能力
    #   AF-2 SDI-4 肯定词**跨主体借用**（「含住院津贴并附CAR-T治疗介绍」）
    #   AF-3 SDI-4 重疾肯定证据取自**身份字段**（name / type）+ 记录级存疑未调和
    #   AF-4 SDI-4 结构化条件**只看一层 key** → 嵌套 `payment.conditions` 逃逸
    #   AF-5 SDI-4 保费口径：宣称「权威费率」+ 缺费率编造 `coverage_amount*0.01`
    #
    # ⚠ **断言口径铁律**：一律写成**行为不变式**（不是「宣称数 = 0」）。
    print("\nTest 9: 残余 AF 漂移守卫（5 类根因）")

    # ── 9.1 AF-1：三个已发布脚本**不得**出现网络能力 token ─────────────
    _NET_TOKENS = ("requests", "urllib", "http", "socket", "aiohttp",
                   "httpx", "urlopen")
    _net_hits = []
    for _fn in ("needs_analyzer.py", "premium_calculator.py", "plan_designer.py"):
        _src_f = open(os.path.join(SKILL_DIR, "scripts", _fn),
                      encoding="utf-8").read()
        for _tok in _NET_TOKENS:
            for _m in re.finditer(r"\b" + re.escape(_tok) + r"\b", _src_f):
                _net_hits.append("%s:%s@L%d" % (_fn, _tok,
                                                 _src_f[:_m.start()].count("\n") + 1))
    check("9.1 AF-1 三个已发布脚本**不得**出现网络能力 token（官方 LP1 落点）",
          not _net_hits, f"命中 {len(_net_hits)} 处：{_net_hits[:5]!r}")
    # ⚠ 前置声明**不得**被放宽（官方 remediation 明写禁止）
    _skill_md_f = open(os.path.join(SKILL_DIR, "SKILL.md"), encoding="utf-8").read()
    _fm = _skill_md_f.split("---")
    _front = _fm[1] if len(_fm) > 2 else ""
    _net_out = re.search(r"outbound:\s*(\S+)", _front)
    check("9.1 AF-1 不得靠放宽 `network` 声明消音（须保持 outbound: none）",
          _net_out is not None and _net_out.group(1).lower() == "none",
          f"network.outbound={_net_out.group(1) if _net_out else None!r}")

    # ── 9.2 AF-2：肯定词**跨主体借用**必须被压制（防过度收紧对照）──────
    _AF2 = {"name": "AF2 跨主体借用测试险",
            "key_benefits": ["含住院津贴并附CAR-T治疗介绍"],
            "highlights": "含住院津贴并附CAR-T治疗介绍"}
    _c2 = PD._medical_treatment_claims(_AF2)
    check("9.2 AF-2「含住院津贴并附CAR-T治疗介绍」→ **不得**宣称 CAR-T",
          not any("CAR-T" in str(x) for x in _c2), f"实际 {_c2!r}")
    _AF2_OK = {"name": "AF2 直接授权测试险", "key_benefits": ["含CAR-T治疗费用报销"]}
    _c2ok = PD._medical_treatment_claims(_AF2_OK)
    check("9.2 AF-2 对照组「含CAR-T治疗费用报销」→ **必须**仍可宣称",
          any("CAR-T" in str(x) for x in _c2ok), f"实际 {_c2ok!r}")
    _AF2_PAR = {"name": "AF2 并列已保利益测试险",
                "key_benefits": ["包含原位癌和CAR-T治疗"]}
    _c2par = PD._medical_treatment_claims(_AF2_PAR)
    check("9.2 AF-2 对照组「包含原位癌和CAR-T治疗」→ **必须**仍可宣称"
          "（和 / 及 / 、 并列已保利益**不得**当主体边界）",
          any("CAR-T" in str(x) for x in _c2par), f"实际 {_c2par!r}")
    _AF2_INFO = {"name": "AF2 信息性提及测试险",
                 "key_benefits": ["CAR-T治疗介绍"]}
    _c2info = PD._medical_treatment_claims(_AF2_INFO)
    check("9.2 AF-2「CAR-T治疗介绍」（信息性提及）→ **不得**宣称 CAR-T",
          not any("CAR-T" in str(x) for x in _c2info), f"实际 {_c2info!r}")
    _lim2 = PD._medical_treatment_unverified_limitation(_AF2)
    check("9.2 AF-2 被压制的治疗手段必须**如实报告限制**",
          bool(_lim2), f"实际 {_lim2!r}")

    # ── 9.3 AF-3：身份字段**不得**作重疾肯定证据 + 记录级存疑调和 ─────
    _AF3_TYPE = {"name": "AF3 type 标签测试险", "type": "重疾险",
                 "highlights": "重疾保障，确诊即赔付",
                 "coverage_description": "重疾保障待核实"}
    _st3 = PD._crx_ci_claim_state(_AF3_TYPE)
    check("9.3 AF-3 产品名 / type 标签**不得**单独充当重疾肯定证据",
          not (_st3.get("validated") and _st3.get("allowed")), f"实际 {_st3!r}")
    check("9.3 AF-3 记录级「重疾保障待核实」→ 必须保留**显式 limitation**",
          bool(_st3.get("limitation")), f"实际 {_st3.get('limitation')!r}")
    check("9.3 AF-3 记录级「重疾保障待核实」→ benefits 面**不得**产出肯定卖点",
          PD._crx_key_benefits(_AF3_TYPE, 500000, "standard") == "",
          f"实际 {PD._crx_key_benefits(_AF3_TYPE, 500000, 'standard')!r}")
    check("9.3 AF-3 记录级「重疾保障待核实」→ features 面**不得**产出肯定卖点",
          "确诊即赔付" not in (PD._crx_feature(_AF3_TYPE) or ""),
          f"实际 {PD._crx_feature(_AF3_TYPE)!r}")
    _AF3_OK = {"name": "AF3 明确承保测试险",
               "highlights": "重疾保障，确诊即赔付",
               "coverage_items": [{"treatment": "重大疾病", "covered": True}]}
    _st3ok = PD._crx_ci_claim_state(_AF3_OK)
    check("9.3 AF-3 对照组「承保语义字段的明确肯定证据」→ **必须**仍可宣称",
          bool(_st3ok.get("validated") and _st3ok.get("allowed")),
          f"实际 {_st3ok!r}")
    # 源码级：肯定证据**只**取自承保语义字段
    check("9.3 AF-3 源码级：重疾肯定证据必须走 `_product_coverage_text_leaves`"
          "（排除身份字段）",
          "_product_coverage_text_leaves(product)" in src
          and "_CRX_CI_IDENTITY_FIELDS" in src)

    # ── 9.4 AF-4：嵌套结构化条件必须被识别并压制（扁平形态零漂移）──────
    _AF4_ENTRY = {"treatment": "CAR-T治疗", "covered": True,
                  "payment": {"conditions": [{"hospital": ["指定医院"]}]}}
    check("9.4 AF-4 嵌套 `payment.conditions` → 必须识别为**携带条件**",
          PD._structured_entry_has_condition(_AF4_ENTRY) is True,
          f"实际 {PD._structured_entry_has_condition(_AF4_ENTRY)!r}")
    _AF4_HOSP = {"treatment": "CAR-T治疗", "covered": True,
                 "payment": {"hospital": ["指定医院"]}}
    check("9.4 AF-4 嵌套医院限制 {\"hospital\": [...]} → 必须识别为**携带条件**",
          PD._structured_entry_has_condition(_AF4_HOSP) is True,
          f"实际 {PD._structured_entry_has_condition(_AF4_HOSP)!r}")
    _AF4_PROD = {"name": "AF4 嵌套条件测试险",
                 "coverage_items": [_AF4_ENTRY],
                 "key_benefits": ["含CAR-T治疗费用报销"]}
    _kw4 = PD._structured_condition_keywords(_AF4_PROD)
    check("9.4 AF-4 嵌套条件必须**关联到对应治疗手段**（保留限制与治疗的关联）",
          "CAR-T" in _kw4, f"实际 {_kw4!r}")
    _c4 = PD._medical_treatment_claims(_AF4_PROD)
    check("9.4 AF-4 嵌套条件 → **不得**产出无条件治疗宣称",
          not any("CAR-T" in str(x) for x in _c4), f"实际 {_c4!r}")
    _lim4 = PD._medical_treatment_unverified_limitation(_AF4_PROD)
    check("9.4 AF-4 嵌套条件被压制 → 必须**如实报告限制**",
          bool(_lim4), f"实际 {_lim4!r}")
    _AF4_FLAT = {"treatment": "CAR-T治疗", "covered": True,
                 "payment_status": "已承保"}
    check("9.4 AF-4 对照组 扁平形态 {\"covered\": True, \"payment_status\": \"已承保\"}"
          "→ **不得**被判为携带条件（既有形态零漂移）",
          PD._structured_entry_has_condition(_AF4_FLAT) is False,
          f"实际 {PD._structured_entry_has_condition(_AF4_FLAT)!r}")
    check("9.4 AF-4 对照组 扁平形态 → 仍判 affirmative",
          PD._structured_value_state(_AF4_FLAT) == "affirmative",
          f"实际 {PD._structured_value_state(_AF4_FLAT)!r}")

    # ── 9.5 AF-5：保费口径诚实化（缺费率不编造 + 非绑定估算标记 + 披露）──
    _AF5 = {"id": "AF5-norate", "name": "AF5 缺费率测试险", "company": "测试公司",
            "type": "重疾险", "payment_terms": ["年交"], "premium_per_10k": None}
    _p5 = PC.calculate_premium(_AF5, 35, "男", 500000, "年交")
    check("9.5 AF-5 缺费率 → **不得**编造 `coverage_amount * 0.01` 兜底价",
          not (isinstance(_p5, (int, float))
               and abs(float(_p5) - 500000 * 0.01) < 1e-6),
          f"实际 {_p5!r}（1% 兜底 = 5000.0）")
    _res5 = PC.calculate_all_premiums(35, "男", 500000)
    _meta5 = _res5.get("_meta", {})
    check("9.5 AF-5 `_meta` 必须带**定价专用**的非绑定估算标记",
          _meta5.get("pricing_basis") == "heuristic_estimate"
          and _meta5.get("premium_is_estimate") is True,
          f"pricing_basis={_meta5.get('pricing_basis')!r} "
          f"premium_is_estimate={_meta5.get('premium_is_estimate')!r}")
    _d5 = " ".join(_meta5.get("disclaimers", []))
    check("9.5 AF-5 `_meta.disclaimers` 必须披露**定价限制**"
          "（非绑定 / 启发式 / 通用费率 / 不构成报价）",
          ("非绑定" in _d5 and "启发式" in _d5 and "通用费率" in _d5
           and "不构成" in _d5),
          f"实际 {_meta5.get('disclaimers')!r}")
    _bad5 = [k for k, v in _res5.items()
             if k != "_meta" and (v.get("pricing_basis") != "heuristic_estimate"
                                  or v.get("premium_is_estimate") is not True)]
    check("9.5 AF-5 **每个**产品结果都必须带非绑定估算标记",
          not _bad5, f"异常 {len(_bad5)} 条：{_bad5[:5]!r}")
    _nr5 = [k for k, v in _res5.items() if k != "_meta" and v.get("premium_unavailable")]
    _bad5b = [k for k in _nr5
              if _res5[k].get("annual_premium") is not None
              or any(v is not None
                     for v in (_res5[k].get("premiums_by_term") or {}).values())]
    check("9.5 AF-5 缺费率产品必须标记 `premium_unavailable` 且**不输出任何数字**",
          not _bad5b, f"缺费率 {len(_nr5)} 款 · 仍出数字 {len(_bad5b)} 条：{_bad5b[:5]!r}")
    _pcsrc5 = open(os.path.join(SKILL_DIR, "scripts", "premium_calculator.py"),
                    encoding="utf-8").read()
    _auth5 = re.findall(r"权威费率|精确保费|实缴保费|正式报价|保险公司报价", _pcsrc5)
    check("9.5 AF-5 保费脚本**不得**宣称权威费率 / 正式报价（官方点名的文档漂移）",
          not _auth5, f"命中 {_auth5[:5]!r}")
    # ⚠ 只看**可执行代码**（AST 解析，天然排除注释与文档字符串）
    _pc_code5 = "\n".join(
        ln for ln in _pcsrc5.splitlines()
        if not ln.lstrip().startswith("#"))
    try:
        _pc_tree5 = ast.parse(_pcsrc5)
        _pc_nums5 = [n.value for n in ast.walk(_pc_tree5)
                     if isinstance(n, ast.Constant)
                     and isinstance(n.value, (int, float))
                     and not isinstance(n.value, bool)
                     and abs(float(n.value) - 0.01) < 1e-12]
    except SyntaxError:
        _pc_nums5 = ["<parse error>"]
    # ⚠ 注释 / 文档字符串里允许写明「整改前的兜底口径」→ 只查
    #    **真正会被执行的表达式**：AST 里是否存在 `X * 0.01` 形式的乘法
    _pc_mul5 = []
    for _n in ast.walk(_pc_tree5):
        if isinstance(_n, ast.BinOp) and isinstance(_n.op, ast.Mult):
            for _side in (_n.left, _n.right):
                if (isinstance(_side, ast.Constant)
                        and isinstance(_side.value, (int, float))
                        and not isinstance(_side.value, bool)
                        and abs(float(_side.value) - 0.01) < 1e-12):
                    _pc_mul5.append(ast.dump(_n)[:80])
    check("9.5 AF-5 源码级：缺费率必须走 `_parse_rate_per_10k` 且**不得**有 0.01 兜底",
          "_parse_rate_per_10k" in _pcsrc5
          and not _pc_nums5
          and not _pc_mul5,
          f"仍含 0.01 兜底：数值常量 {_pc_nums5[:3]!r} · "
          f"乘法表达式 {_pc_mul5[:3]!r}")

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    for name, ok in results:
        print(f"  {PASS if ok else FAIL} {name}")
    print(f"\n{passed}/{total} tests passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
