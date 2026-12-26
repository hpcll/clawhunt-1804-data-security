# Task 5/5 — Data Security & Compliance Module (Prototype)

Runnable prototype for the rider-recruitment platform's security module:
tokenization vault, PII masking SDK, RBAC with data scoping, hash-chained
audit log, and retention/deletion policies. **All data is synthetic** —
no real personal information anywhere in code, samples, or tests.

## Run

```bash
docker compose up --build        # service on http://localhost:8080
curl localhost:8080/health
```

Without Docker (Python 3.12+, standard library only, zero dependencies):

```bash
python3 -m app.main              # PORT env var overrides 8080
```

Demo endpoints (payload shapes mirror interface contract v1):

```bash
curl -X POST localhost:8080/api/v1/vault/tokenize -d '{"fields":{"name":"张伟","phone":"13800001111"},"actor":{"user_id":"rec-1","role":"recruiter","city":"深圳市","station":"南山站"},"city":"深圳市","station":"南山站"}'
curl -X POST localhost:8080/api/v1/masking/mask -d '{"text":"我叫张伟，电话13800001111"}'
curl localhost:8080/api/v1/audit/verify
```

## Test (one command)

```bash
python3 -m unittest discover -s tests -v
python3 scripts/recall_report.py     # masking recall over 240 synthetic samples
python3 scripts/verify_audit.py      # audit-chain tamper localisation
```

## Modules

| Module | What it does |
|---|---|
| `app/vault.py` | `tokenize` / `detokenize`; field-level encryption at rest; detokenize requires authorised role **and** a stated reason; every attempt audited |
| `app/crypto.py` | Encryption interface with versioned keys + rotation (old ciphertext stays readable) |
| `app/masking.py` | Masking SDK: Chinese names (context-aware), mobile, ID card, bank card, detailed address → typed placeholders + controlled restore |
| `app/synthetic.py` | Seeded synthetic corpus generator (≥200 samples, ground truth included; spaced/hyphenated numbers, mixed-format addresses) |
| `app/rbac.py` | Five roles (recruiter / station manager / operations / admin / auditor) + city/station data-scope checks |
| `app/audit.py` | Append-only hash-chained audit log; `verify()` pinpoints the first tampered row; bulk view/export anomaly hook |
| `app/retention.py` | Retention policies with injectable clock: non-hired 90d, raw dialogue 30d, consent withdrawal immediate, minor 24h, audit ≥6 months |

## Acceptance mapping

0. **Runnable artifact** — this repo; `docker compose up` or `python3 -m app.main`; tests one command.
1. **Vault + field encryption** — `vault.py`/`crypto.py`; test asserts raw store contains no plaintext and old data decrypts after key rotation.
2. **Masking + corpus** — `masking.py`/`synthetic.py`; `scripts/recall_report.py` measures recall (targets: phone/ID 100%, name/address ≥95%) and false positives.
3. **Detokenize guardrails** — no permission / no reason / cross-scope all rejected and audit-logged (tests).
4. **Tamper-evident audit** — hash chain; `scripts/verify_audit.py` pinpoints a tampered row; bulk-access alerts.
5. **Retention/deletion** — `retention.py`; time-travel test covers 90d/30d/withdrawal/minor/audit-anonymise.
6. **RBAC + scope** — role matrix + cross-city/station rejection tests per role.
7. **Security self-test** — zero third-party dependencies in the prototype (nothing to scan); OWASP checklist + dependency scan ship with the production build.
8. **Docs/tests** — this README, contract-shaped endpoints, one-command suite.

## Honest prototype notes

- **Demo cipher**: Python's standard library has no AES-GCM, so `crypto.py`
  uses an HMAC-SHA256 encrypt-then-MAC construction to demonstrate the
  interface, key separation, and rotation semantics. Production swaps the
  internals for **AES-256-GCM (SM4 optional) behind a KMS adapter** —
  callers and ciphertext versioning stay identical.
- **Shell**: the demo service is stdlib `http.server` with in-memory
  stores. Production per contract v1: FastAPI + PostgreSQL 16 + Redis 7.2,
  RBAC checks as FastAPI dependencies, OpenAPI + contract tests.
- Consent records and data-subject request tracking (view/correct/delete/
  copy with deadlines) are part of the production scope; retention hooks
  for withdrawal already exist here.
