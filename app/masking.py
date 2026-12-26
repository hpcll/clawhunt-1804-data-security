"""PII masking SDK: detect + placeholder-replace + controlled restore.

Detects Chinese mobile numbers, ID card numbers, bank card numbers,
Chinese names (context-aware) and detailed addresses. Replacement uses
typed placeholders ([PHONE_1], [ID_CARD_1], ...); restore() maps them
back and is meant for controlled environments only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# --- patterns (applied in order; earlier types win on overlap) -------------
_ID_CARD = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
# 16-19 digit bank cards, optionally grouped by spaces/hyphens every 4.
_BANK_CARD = re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}\d{4,7}(?!\d)")
# Mobile: 1[3-9]xxxxxxxxx, optionally grouped 3-4-4 with space/hyphen.
_PHONE = re.compile(r"(?<!\d)1[3-9]\d[ -]?\d{4}[ -]?\d{4}(?!\d)")
# Detailed address: province/city ... road/street ... number, or
# district + road + number forms used in the synthetic corpus.
_PROVINCES = (
    "广东|浙江|江苏|四川|湖北|陕西|河南|山东|福建|湖南|河北|安徽|江西|辽宁|"
    "吉林|黑龙江|山西|甘肃|青海|云南|贵州|海南|内蒙古|广西|西藏|宁夏|新疆"
)
_ADDRESS = re.compile(
    r"(?:(?:" + _PROVINCES + r")(?:省|自治区))?"
    r"(?:[\u4e00-\u9fa5]{2,4}市)?"
    r"[\u4e00-\u9fa5]{2,4}(?:区|县)"
    r"[\u4e00-\u9fa5A-Za-z0-9]{2,6}(?:路|街|大道|巷)"
    r"\d+号(?:\d+栋)?(?:\d+室)?"
)
_SURNAMES = (
    "王李张刘陈杨黄赵周吴徐孙胡朱高林何郭马罗梁宋郑谢韩唐冯于董萧程曹袁邓许傅沈曾彭吕苏卢蒋蔡贾丁魏薛叶阎余潘杜戴夏钟汪田任姜范方石姚谭廖邹熊金陆郝孔白崔康毛邱秦江史顾侯邵孟龙万段雷钱汤尹黎易常武莫贺赖龚文"
)
_NAME_CONTEXT = re.compile(
    r"(?:姓名|候选人|联系人|我叫|名字是|我是)[:：]?\s*"
    r"([" + _SURNAMES + r"][\u4e00-\u9fa5]{1,2})"
)

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ID_CARD", _ID_CARD),
    ("BANK_CARD", _BANK_CARD),
    ("PHONE", _PHONE),
    ("ADDRESS", _ADDRESS),
]


@dataclass
class MaskResult:
    text: str
    mapping: dict[str, str] = field(default_factory=dict)  # placeholder -> original
    found: list[tuple[str, str]] = field(default_factory=list)  # (type, original)


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def mask(text: str) -> MaskResult:
    """Replace detected PII with typed placeholders."""
    spans: list[tuple[int, int, str, str]] = []  # start, end, type, original

    def overlaps(start: int, end: int) -> bool:
        return any(start < e and end > s for s, e, _, _ in spans)

    for kind, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            original = m.group(0)
            digits = re.sub(r"\D", "", original)
            if kind == "BANK_CARD" and not (16 <= len(digits) <= 19 and _luhn_ok(digits)):
                continue
            if kind == "PHONE" and len(digits) != 11:
                continue
            if not overlaps(m.start(), m.end()):
                spans.append((m.start(), m.end(), kind, original))

    for m in _NAME_CONTEXT.finditer(text):
        start, end = m.span(1)
        if not overlaps(start, end):
            spans.append((start, end, "NAME", m.group(1)))

    spans.sort()
    counters: dict[str, int] = {}
    mapping: dict[str, str] = {}
    found: list[tuple[str, str]] = []
    out, cursor = [], 0
    for start, end, kind, original in spans:
        counters[kind] = counters.get(kind, 0) + 1
        placeholder = f"[{kind}_{counters[kind]}]"
        mapping[placeholder] = original
        found.append((kind, original))
        out.append(text[cursor:start])
        out.append(placeholder)
        cursor = end
    out.append(text[cursor:])
    return MaskResult(text="".join(out), mapping=mapping, found=found)


def restore(masked_text: str, mapping: dict[str, str]) -> str:
    """Controlled-environment restore of placeholders to originals."""
    result = masked_text
    for placeholder in sorted(mapping, key=len, reverse=True):
        result = result.replace(placeholder, mapping[placeholder])
    return result
