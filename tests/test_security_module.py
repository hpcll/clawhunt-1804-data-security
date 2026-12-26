"""Acceptance-mapped tests. Run: python3 -m unittest discover -s tests -v"""
import unittest

from app.audit import AuditLog
from app.crypto import Cipher, DecryptionError
from app.masking import mask, restore
from app.rbac import Actor, RecordScope, AccessDenied, can
from app.retention import Record, run_cleanup, DAY
from app.synthetic import generate
from app.vault import Vault

SCOPE = RecordScope(city="深圳市", station="南山站")
MANAGER = Actor("mgr-1", "station_manager", city="深圳市", station="南山站")
RECRUITER = Actor("rec-1", "recruiter", city="深圳市", station="南山站")
ADMIN = Actor("adm-1", "admin")
AUDITOR = Actor("aud-1", "auditor")
OPS = Actor("ops-1", "operations", city="深圳市", station="南山站")


class TestCryptoAndVault(unittest.TestCase):
    def test_roundtrip_and_tamper_detection(self):
        cipher = Cipher()
        token = cipher.encrypt_field("13800001111")
        self.assertNotIn("13800001111", token)
        self.assertEqual(cipher.decrypt_field(token), "13800001111")
        parts = token.split(".")
        parts[3] = ("A" if parts[3][0] != "A" else "B") + parts[3][1:]
        with self.assertRaises(DecryptionError):
            cipher.decrypt_field(".".join(parts))

    def test_no_plaintext_in_store_and_rotation_keeps_old_data(self):
        vault = Vault()
        token = vault.tokenize({"name": "张伟", "phone": "13800001111"},
                               RECRUITER, SCOPE)
        raw = str(vault.raw_rows())
        self.assertNotIn("张伟", raw)
        self.assertNotIn("13800001111", raw)
        vault.rotate_keys(ADMIN)
        token2 = vault.tokenize({"name": "李娜"}, RECRUITER, SCOPE)
        self.assertEqual(
            vault.detokenize(token, MANAGER, "面试确认")["phone"], "13800001111")
        self.assertEqual(
            vault.detokenize(token2, MANAGER, "面试确认")["name"], "李娜")

    def test_detokenize_guardrails_and_audit(self):
        vault = Vault()
        token = vault.tokenize({"phone": "13800001111"}, RECRUITER, SCOPE)
        with self.assertRaises(AccessDenied):  # no reason
            vault.detokenize(token, MANAGER, "")
        with self.assertRaises(AccessDenied):  # no permission
            vault.detokenize(token, RECRUITER, "想看")
        other_city = Actor("mgr-2", "station_manager", city="广州市", station="天河站")
        with self.assertRaises(AccessDenied):  # cross-scope
            vault.detokenize(token, other_city, "面试确认")
        denied = [r for r in vault.audit.rows if r.event == "detokenize_denied"]
        self.assertEqual(len(denied), 3)
        vault.detokenize(token, MANAGER, "面试确认")
        self.assertEqual(vault.audit.verify(), None)


class TestMasking(unittest.TestCase):
    def test_recall_targets_on_synthetic_corpus(self):
        samples = generate(240)
        self.assertGreaterEqual(len(samples), 200)
        from collections import Counter
        total, hit = Counter(), Counter()
        for sample in samples:
            found = set(mask(sample.text).found)
            for kind, original in sample.entities.items():
                total[kind] += 1
                hit[kind] += (kind, original) in found
        self.assertEqual(hit["PHONE"], total["PHONE"])       # 100%
        self.assertEqual(hit["ID_CARD"], total["ID_CARD"])   # 100%
        self.assertGreaterEqual(hit["NAME"] / total["NAME"], 0.95)
        self.assertGreaterEqual(hit["ADDRESS"] / total["ADDRESS"], 0.95)
        self.assertGreaterEqual(hit["BANK_CARD"] / total["BANK_CARD"], 0.95)

    def test_placeholder_and_controlled_restore(self):
        text = "我叫张伟，电话138 0000 1111，住广东省深圳市南山区科技园路88号。"
        result = mask(text)
        self.assertNotIn("张伟", result.text)
        self.assertNotIn("138", result.text)
        self.assertEqual(restore(result.text, result.mapping), text)


class TestRbac(unittest.TestCase):
    def test_role_matrix_and_scope(self):
        self.assertTrue(can(RECRUITER, "view_masked", SCOPE))
        self.assertFalse(can(RECRUITER, "view_full", SCOPE))
        self.assertFalse(can(RECRUITER, "export", SCOPE))
        self.assertTrue(can(OPS, "export", SCOPE))
        self.assertFalse(can(OPS, "detokenize", SCOPE))
        self.assertTrue(can(AUDITOR, "audit_read"))
        self.assertFalse(can(AUDITOR, "modify", SCOPE))
        self.assertTrue(can(ADMIN, "delete", SCOPE))
        far = RecordScope(city="广州市", station="天河站")
        self.assertFalse(can(RECRUITER, "view_masked", far))   # cross-city
        self.assertFalse(can(MANAGER, "detokenize", far))      # cross-station


class TestAudit(unittest.TestCase):
    def test_hash_chain_tamper_pinpoint(self):
        log = AuditLog()
        for i in range(8):
            log.append("u1", "view", f"record={i}", ts=1_700_000_000 + i)
        self.assertIsNone(log.verify())
        log.rows[5].detail = "record=forged"
        self.assertEqual(log.verify(), 5)

    def test_bulk_access_alert(self):
        log = AuditLog()
        for i in range(60):
            log.append("bulk-user", "export", f"r={i}", ts=1_700_000_000 + i)
        self.assertIn("bulk-user", log.bulk_access_alerts(threshold=50))


class TestRetention(unittest.TestCase):
    def test_time_travel_cleanup(self):
        now = 1_700_000_000.0
        records = [
            Record("c-old", "candidate_non_hired", now - 91 * DAY),
            Record("c-new", "candidate_non_hired", now - 10 * DAY),
            Record("d-old", "raw_dialogue", now - 31 * DAY),
            Record("withdrawn", "candidate_non_hired", now - DAY,
                   consent_withdrawn=True),
            Record("minor-old", "minor", now - 2 * DAY),
            Record("audit-old", "audit_log", now - 200 * DAY),
        ]
        report = run_cleanup(records, now)
        self.assertEqual(set(report.deleted),
                         {"c-old", "d-old", "withdrawn", "minor-old"})
        self.assertEqual(report.anonymised, ["audit-old"])
        self.assertEqual(report.kept, ["c-new"])


if __name__ == "__main__":
    unittest.main()
