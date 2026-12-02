"""Unit tests for NordicGuard (Swedish PII, Schrems II, Vector DB GDPR, DPIA)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nordic_aegis_mcp.nordic_guard import (
    audit_schrems_ii_flows,
    audit_vectordb_gdpr,
    generate_dpia_report,
    luhn_valid,
    scan_nordic_pii,
)

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "vulnerable_rag_app"


class TestNordicGuard(unittest.TestCase):
    def test_luhn_checksum_validation(self) -> None:
        self.assertTrue(luhn_valid("9001010017"))
        self.assertFalse(luhn_valid("9001010018"))  # Invalid check digit
        self.assertFalse(luhn_valid("12345"))

    def test_scan_nordic_pii_and_pseudonymize(self) -> None:
        sample = "Patient 900101-0017 (anna@clinic.se) vs random 900101-0018"
        res = scan_nordic_pii(text=sample, pseudonymize=True)
        rule_ids = [f["rule_id"] for f in res["findings"]]
        self.assertIn("GDPR-PNR-001", rule_ids)
        self.assertIn("GDPR-EMAIL-001", rule_ids)
        self.assertEqual(rule_ids.count("GDPR-PNR-001"), 1)  # Only Luhn-valid PNR flagged
        self.assertIn("<PNR_1>", res["pseudonymized_text"])
        self.assertIn("<EMAIL_1>", res["pseudonymized_text"])
        self.assertNotIn("900101-0017", res["pseudonymized_text"])

    def test_schrems_ii_and_vectordb_on_vulnerable_example(self) -> None:
        schrems = audit_schrems_ii_flows(str(EXAMPLES_DIR))
        rule_ids = [f["rule_id"] for f in schrems["findings"]]
        self.assertIn("SCHREMS-II-001", rule_ids)
        self.assertIn("SCHREMS-II-002", rule_ids)

        vec = audit_vectordb_gdpr(str(EXAMPLES_DIR))
        vec_rules = [f["rule_id"] for f in vec["findings"]]
        self.assertIn("GDPR-VEC-001", vec_rules)
        self.assertIn("GDPR-VEC-002", vec_rules)
        self.assertIn("GDPR-VEC-003", vec_rules)

    def test_generate_dpia_report(self) -> None:
        report = generate_dpia_report(str(EXAMPLES_DIR))
        self.assertIn("Technical GDPR & AI Security DPIA Evidence Report", report)
        self.assertIn("GDPR-PNR-001", report)
        self.assertIn("SCHREMS-II-001", report)
        self.assertIn("GDPR-VEC-001", report)


if __name__ == "__main__":
    unittest.main()
