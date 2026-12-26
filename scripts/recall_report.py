#!/usr/bin/env python3
"""Masking recall / false-positive report over the synthetic corpus.

Usage: python3 scripts/recall_report.py [sample_count]
Targets: PHONE & ID_CARD recall 100%, NAME & ADDRESS >= 95%.
"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.masking import mask
from app.synthetic import generate


def main() -> int:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 240
    samples = generate(count)
    total, hit, false_pos = Counter(), Counter(), Counter()
    for sample in samples:
        result = mask(sample.text)
        found = {(kind, original) for kind, original in result.found}
        for kind, original in sample.entities.items():
            total[kind] += 1
            if (kind, original) in found:
                hit[kind] += 1
        truth = {(k, v) for k, v in sample.entities.items()}
        for kind, original in found - truth:
            false_pos[kind] += 1
    print(f"samples={len(samples)}")
    ok = True
    for kind in sorted(total):
        recall = hit[kind] / total[kind] if total[kind] else 1.0
        print(f"{kind:10s} recall {hit[kind]}/{total[kind]} = {recall:.2%} "
              f"false_positives={false_pos[kind]}")
        target = 1.0 if kind in {"PHONE", "ID_CARD"} else 0.95
        ok = ok and recall >= target
    print("TARGETS:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
