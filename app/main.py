"""Runnable demo service (stdlib http.server).

Production swaps this shell for FastAPI + PostgreSQL + Redis per contract
v1; routes and payload shapes mirror the contract:
  GET  /health
  POST /api/v1/vault/tokenize    {fields, actor, city, station}
  POST /api/v1/vault/detokenize  {token, actor, reason}
  POST /api/v1/masking/mask      {text}
  GET  /api/v1/audit/verify
Actor: {"user_id", "role", "city", "station"}.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from .audit import AuditLog
from .masking import mask
from .rbac import Actor, RecordScope, AccessDenied
from .vault import Vault

AUDIT = AuditLog()
VAULT = Vault(audit=AUDIT)


def _actor(data: dict) -> Actor:
    a = data.get("actor", {})
    return Actor(user_id=a.get("user_id", "demo"), role=a.get("role", "recruiter"),
                 city=a.get("city"), station=a.get("station"))


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": "data-security-proto"})
        elif self.path == "/api/v1/audit/verify":
            bad = AUDIT.verify()
            self._send(200, {"rows": len(AUDIT.rows), "intact": bad is None,
                             "first_broken_index": bad})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            data = self._body()
            if self.path == "/api/v1/vault/tokenize":
                token = VAULT.tokenize(
                    data["fields"], _actor(data),
                    RecordScope(city=data["city"], station=data["station"]))
                self._send(200, {"token": token})
            elif self.path == "/api/v1/vault/detokenize":
                fields = VAULT.detokenize(data["token"], _actor(data),
                                          data.get("reason", ""))
                self._send(200, {"fields": fields})
            elif self.path == "/api/v1/masking/mask":
                result = mask(data["text"])
                self._send(200, {"masked": result.text,
                                 "found": [list(f) for f in result.found]})
            else:
                self._send(404, {"error": "not found"})
        except AccessDenied as exc:
            self._send(403, {"error": str(exc)})
        except (KeyError, ValueError) as exc:
            self._send(400, {"error": str(exc)})

    def log_message(self, *args) -> None:  # keep demo logs clean
        pass


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
