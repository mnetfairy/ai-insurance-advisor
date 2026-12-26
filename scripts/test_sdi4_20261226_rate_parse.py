"""官方 SDI-4（2026-12-26 公开复扫）回归测试：费率**整体带符号**解析。

⚠ 本轮只落地**费率解析**整改（负号 / 非法格式 ⇒ 显式拒绝 · fail-closed）；
  除外词剥离边界与保险期间/续保角色两项整改**未落地**（验收器语料不变式闸门
  ad/af 拒绝发布，见本轮巡检报告）⇒ 不在此处断言其行为。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import premium_calculator as PC  # noqa: E402


def test_negative_or_malformed_rate_rejected():
    for value in ("-50", "-0", "0", "1-2", "50%", "abc", "", None, True, 0, -1):
        assert PC._parse_rate_per_10k(value) is None
    assert not PC._product_rate_available(
        {"type": "重疾险", "premium_per_10k": "-50"})


def test_valid_rate_still_parsed():
    assert PC._parse_rate_per_10k(3000) == 3000.0
    assert PC._parse_rate_per_10k("50") == 50.0
