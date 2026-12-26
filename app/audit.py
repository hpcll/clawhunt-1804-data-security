"""Append-only, hash-chained audit log.

Each row commits to the previous row's hash, so editing, deleting or
reordering any historical row breaks the chain at a pinpointable index.
Retention policy: rows are kept >= 6 months (enforced by the retention
job configuration, see retention.py); the log itself never mutates rows.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field

GENESIS = "0" * 64
EVENT_TYPES = {"view", "modify", "export", "delete", "config_change",
               "tokenize", "detokenize", "detokenize_denied", "login"}


def _row_hash(prev_hash: str, ts: float, actor: str, event: str, detail: str) -> str:
    payload = json.dumps(
        [prev_hash, ts, actor, event, detail], ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class AuditRow:
    index: int
    ts: float
    actor: str
    event: str
    detail: str
    prev_hash: str
    row_hash: str


@dataclass
class AuditLog:
    rows: list[AuditRow] = field(default_factory=list)

    def append(self, actor: str, event: str, detail: str = "",
               ts: float | None = None) -> AuditRow:
        if event not in EVENT_TYPES:
            raise ValueError(f"unknown audit event: {event}")
        ts = time.time() if ts is None else ts
        prev = self.rows[-1].row_hash if self.rows else GENESIS
        row = AuditRow(
            index=len(self.rows), ts=ts, actor=actor, event=event,
            detail=detail, prev_hash=prev,
            row_hash=_row_hash(prev, ts, actor, event, detail),
        )
        self.rows.append(row)
        return row

    def verify(self) -> int | None:
        """Return index of first broken row, or None if the chain is intact."""
        prev = GENESIS
        for i, row in enumerate(self.rows):
            if row.index != i or row.prev_hash != prev:
                return i
            if row.row_hash != _row_hash(prev, row.ts, row.actor, row.event, row.detail):
                return i
            prev = row.row_hash
        return None

    def bulk_access_alerts(self, window_seconds: float = 3600,
                           threshold: int = 50) -> list[str]:
        """Anomaly hook: actors with > threshold view/export events in a window."""
        alerts: list[str] = []
        events = [r for r in self.rows if r.event in {"view", "export"}]
        for i, row in enumerate(events):
            count = sum(
                1 for r in events[i:]
                if r.actor == row.actor and r.ts - row.ts <= window_seconds
            )
            if count > threshold and row.actor not in alerts:
                alerts.append(row.actor)
        return alerts
