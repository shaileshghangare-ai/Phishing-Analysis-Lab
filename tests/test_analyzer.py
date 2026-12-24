import sys
from pathlib import Path
import unittest

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))

from analyzer import analyze_email


class TestPhishingAnalyzer(unittest.TestCase):

    def setUp(self):
        self.benign = analyze_email(BASE / "samples/benign.eml")
        self.suspicious = analyze_email(BASE / "samples/suspicious.eml")
        self.unknown = analyze_email(BASE / "samples/unknown.eml")

    def test_benign_classification(self):
        self.assertEqual(self.benign["risk"], "LOW")

    def test_suspicious_classification(self):
        self.assertEqual(self.suspicious["risk"], "HIGH")

    def test_unknown_classification(self):
        self.assertEqual(self.unknown["risk"], "REVIEW")

    def test_risk_score(self):
        self.assertEqual(self.suspicious["score"], 100)

    def test_authentication(self):
        for method in ["spf", "dkim", "dmarc"]:
            self.assertEqual(self.suspicious[method], "fail")
            self.assertEqual(self.benign[method], "pass")
            self.assertEqual(self.unknown[method], "unknown")

    def test_url_extraction(self):
        self.assertEqual(
            self.suspicious["urls"],
            ["http://training.invalid/test"]
        )

    def test_domain_extraction(self):
        self.assertEqual(
            self.suspicious["domains"],
            ["training.invalid"]
        )

    def test_detection_indicators(self):
        self.assertEqual(len(self.suspicious["indicators"]), 5)
        self.assertEqual(self.benign["indicators"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)