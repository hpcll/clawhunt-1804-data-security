"""Retention & deletion policies with parameterised time (time-travel tests).

Defaults from the brief:
- non-hired candidate data: 90 days
- raw dialogue: 30 days
- consent withdrawal: delete immediately
- minor data: delete within 24 hours
- audit log: retained >= 6 months (never deleted by this job before that)
"""

from __future__ import annotations

from dataclasses import dataclass, field

DAY = 86400.0

POLICIES: dict[str, float] = {
    "candidate_non_hired": 90 * DAY,
    "raw_dialogue": 30 * DAY,
    "minor": 1 * DAY,
    "audit_log": 180 * DAY,
}


@dataclass
class Record:
    record_id: str
    category: str
    created_at: float
    consent_withdrawn: bool = False
    deleted: bool = False
    anonymised: bool = False


@dataclass
class DeletionReport:
    deleted: list[str] = field(default_factory=list)
    anonymised: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)


def run_cleanup(records: list[Record], now: float) -> DeletionReport:
    """Apply retention policies as of `now` (injectable clock)."""
    report = DeletionReport()
    for rec in records:
        if rec.deleted:
            continue
        if rec.consent_withdrawn:
            rec.deleted = True
            report.deleted.append(rec.record_id)
            continue
        ttl = POLICIES.get(rec.category)
        if ttl is not None and now - rec.created_at >= ttl:
            if rec.category == "audit_log":
                # Audit rows are anonymised, never hard-deleted by this job.
                rec.anonymised = True
                report.anonymised.append(rec.record_id)
            else:
                rec.deleted = True
                report.deleted.append(rec.record_id)
        else:
            report.kept.append(rec.record_id)
    return report
