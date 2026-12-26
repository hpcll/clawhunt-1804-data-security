"""Synthetic PII corpus generator (>=200 samples, ground truth included).

Every value is generated from seeded RNG pools — no real personal data.
Samples include spaced/hyphenated phone and bank numbers, mixed-format
addresses and context-embedded names, mirroring the acceptance corpus.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

_SURNAMES = list("王李张刘陈杨黄赵周吴徐孙胡朱高林何郭马罗梁宋郑谢韩唐冯董萧程曹袁邓许傅沈曾彭吕苏蒋蔡贾丁魏薛叶阎余潘杜戴夏钟汪田任姜范方石姚谭廖邹熊金陆郝孔白崔康毛邱秦江史顾侯邵孟龙万段雷钱汤尹黎易常武莫贺赖龚文")
_GIVEN = ["伟", "娜", "磊", "洋", "艳", "勇", "杰", "涛", "明", "超", "雪", "晨",
          "子涵", "雨泽", "欣怡", "浩然", "一诺", "嘉琪", "思远", "梦洁", "建国",
          "秀英", "海峰", "春梅", "志强", "小红", "文博", "雅婷", "天宇", "晓彤"]
_CITIES = [("广东省", "深圳市", "南山区", "科技园路"), ("广东省", "广州市", "天河区", "体育西路"),
           ("浙江省", "杭州市", "西湖区", "文三路"), ("江苏省", "南京市", "鼓楼区", "中山北路"),
           ("四川省", "成都市", "武侯区", "人民南路"), ("湖北省", "武汉市", "江汉区", "解放大道"),
           ("陕西省", "西安市", "雁塔区", "小寨东路"), ("河南省", "郑州市", "金水区", "花园路"),
           ("山东省", "济南市", "历下区", "经十路"), ("福建省", "厦门市", "思明区", "厦禾路")]
_TEMPLATES = [
    "候选人姓名：{name}，手机号{phone}，身份证{id_card}，地址：{address}，银行卡{bank}。",
    "我叫{name}，电话是{phone}，现住{address}，身份证号{id_card}。",
    "联系人{name}，联系电话{phone}，收款银行卡{bank}，住址{address}。",
    "姓名：{name}；手机：{phone}；证件号码{id_card}；详细地址{address}。",
]


@dataclass
class Sample:
    text: str
    entities: dict[str, str]  # type -> original value as embedded


def _phone(rng: random.Random) -> str:
    raw = "1" + rng.choice("3456789") + "".join(rng.choices("0123456789", k=9))
    style = rng.randrange(3)
    if style == 1:
        return f"{raw[:3]} {raw[3:7]} {raw[7:]}"
    if style == 2:
        return f"{raw[:3]}-{raw[3:7]}-{raw[7:]}"
    return raw


def _id_card(rng: random.Random) -> str:
    body = "".join(rng.choices("0123456789", k=17))
    return body + rng.choice("0123456789X")


def _bank_card(rng: random.Random) -> str:
    digits = [rng.choice("456")] + rng.choices("0123456789", k=14)
    # Luhn check digit
    total, alt = 0, True
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    digits.append(str((10 - total % 10) % 10))
    raw = "".join(digits)
    style = rng.randrange(3)
    if style == 1:
        return " ".join(raw[i:i + 4] for i in range(0, 16, 4))
    if style == 2:
        return "-".join(raw[i:i + 4] for i in range(0, 16, 4))
    return raw


def generate(count: int = 240, seed: int = 20261226) -> list[Sample]:
    rng = random.Random(seed)
    samples: list[Sample] = []
    for _ in range(count):
        name = rng.choice(_SURNAMES) + rng.choice(_GIVEN)
        province, city, district, road = rng.choice(_CITIES)
        address = f"{province}{city}{district}{road}{rng.randint(1, 999)}号"
        if rng.random() < 0.4:
            address += f"{rng.randint(1, 30)}栋{rng.randint(101, 2801)}室"
        entities = {
            "NAME": name,
            "PHONE": _phone(rng),
            "ID_CARD": _id_card(rng),
            "BANK_CARD": _bank_card(rng),
            "ADDRESS": address,
        }
        template = rng.choice(_TEMPLATES)
        text = template.format(
            name=name, phone=entities["PHONE"], id_card=entities["ID_CARD"],
            bank=entities["BANK_CARD"], address=address,
        )
        # Ground truth = only entities actually embedded by the template.
        embedded = {k: v for k, v in entities.items() if v in text}
        samples.append(Sample(text=text, entities=embedded))
    return samples
