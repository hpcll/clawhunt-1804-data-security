"""Tokenization vault.

tokenize(fields) stores each field encrypted (field-level) and returns an
opaque token. detokenize requires an authorised role AND a stated reason;
every attempt — granted or denied — writes an audit record. Stored rows
contain ciphertext only (tests inspect the raw store for plaintext).
"""

from __future__ import annotations

import secrets

from .audit import AuditLog
from .crypto import Cipher
from .rbac import Actor, RecordScope, check, AccessDenied


class Vault:
    def __init__(self, cipher: Cipher | None = None,
                 audit: AuditLog | None = None) -> None:
        self.cipher = cipher or Cipher()
        self.audit = audit or AuditLog()
        # token -> {"fields": {name: ciphertext}, "city":..., "station":...}
        self._store: dict[str, dict] = {}

    def tokenize(self, fields: dict[str, str], actor: Actor,
                 scope: RecordScope) -> str:
        check(actor, "modify", scope)
        token = "tok_" + secrets.token_urlsafe(18)
        self._store[token] = {
            "fields": {k: self.cipher.encrypt_field(v) for k, v in fields.items()},
            "city": scope.city,
            "station": scope.station,
        }
        self.audit.append(actor.user_id, "tokenize",
                          f"token={token} fields={sorted(fields)}")
        return token

    def detokenize(self, token: str, actor: Actor, reason: str) -> dict[str, str]:
        row = self._store.get(token)
        if row is None:
            self.audit.append(actor.user_id, "detokenize_denied",
                              f"token={token} cause=unknown_token")
            raise KeyError(f"unknown token: {token}")
        scope = RecordScope(city=row["city"], station=row["station"])
        if not reason or not reason.strip():
            self.audit.append(actor.user_id, "detokenize_denied",
                              f"token={token} cause=missing_reason")
            raise AccessDenied("detokenize requires a stated reason")
        try:
            check(actor, "detokenize", scope)
        except AccessDenied:
            self.audit.append(actor.user_id, "detokenize_denied",
                              f"token={token} cause=permission role={actor.role}")
            raise
        self.audit.append(actor.user_id, "detokenize",
                          f"token={token} reason={reason.strip()}")
        return {k: self.cipher.decrypt_field(v) for k, v in row["fields"].items()}

    def rotate_keys(self, actor: Actor) -> str:
        check(actor, "config_change")
        key_id = self.cipher.keyring.rotate()
        self.audit.append(actor.user_id, "config_change",
                          f"key_rotation new_active={key_id}")
        return key_id

    def raw_rows(self) -> dict[str, dict]:
        """Direct table view (for the no-plaintext acceptance check)."""
        return self._store
