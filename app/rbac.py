"""RBAC: five roles + city/station data-scope checks.

In production these checks are FastAPI dependencies; here they are plain
functions with the same semantics so the policy matrix is unit-testable.
"""

from __future__ import annotations

from dataclasses import dataclass

ROLES = {"recruiter", "station_manager", "operations", "admin", "auditor"}

# action -> roles allowed (before data-scope check)
PERMISSIONS: dict[str, set[str]] = {
    "view_masked": {"recruiter", "station_manager", "operations", "admin", "auditor"},
    "view_full": {"station_manager", "admin"},          # + approval + reason
    "detokenize": {"station_manager", "admin"},          # + reason, audited
    "export": {"operations", "admin"},                   # + approval
    "modify": {"recruiter", "station_manager", "admin"},
    "delete": {"admin"},
    "config_change": {"admin"},
    "audit_read": {"auditor", "admin"},
}

# Roles bound to a data scope; admin/auditor are global (auditor read-only).
SCOPED_ROLES = {"recruiter", "station_manager", "operations"}


@dataclass(frozen=True)
class Actor:
    user_id: str
    role: str
    city: str | None = None
    station: str | None = None

    def __post_init__(self) -> None:
        if self.role not in ROLES:
            raise ValueError(f"unknown role: {self.role}")


@dataclass(frozen=True)
class RecordScope:
    city: str
    station: str


class AccessDenied(Exception):
    pass


def check(actor: Actor, action: str, scope: RecordScope | None = None) -> None:
    """Raise AccessDenied unless actor may perform action within scope."""
    allowed = PERMISSIONS.get(action)
    if allowed is None:
        raise AccessDenied(f"unknown action: {action}")
    if actor.role not in allowed:
        raise AccessDenied(f"role {actor.role} may not {action}")
    if scope is not None and actor.role in SCOPED_ROLES:
        if actor.city is not None and actor.city != scope.city:
            raise AccessDenied("cross-city access denied")
        if actor.station is not None and actor.station != scope.station:
            raise AccessDenied("cross-station access denied")


def can(actor: Actor, action: str, scope: RecordScope | None = None) -> bool:
    try:
        check(actor, action, scope)
        return True
    except AccessDenied:
        return False
