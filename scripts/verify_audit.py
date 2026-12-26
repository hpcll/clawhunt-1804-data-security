#!/usr/bin/env python3
"""Audit hash-chain tamper-localisation demo / verification script.

Builds a chain, tampers one row, and shows verify() pinpoints its index.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.audit import AuditLog


def main() -> int:
    log = AuditLog()
    for i in range(10):
        log.append(f"user-{i % 3}", "view", f"record={i}", ts=1_700_000_000 + i)
    print("intact chain verify ->", log.verify())
    log.rows[4].detail = "record=TAMPERED"
    bad = log.verify()
    print("after tampering row 4, verify ->", bad)
    print("PASS" if bad == 4 else "FAIL")
    return 0 if bad == 4 else 1


if __name__ == "__main__":
    raise SystemExit(main())
