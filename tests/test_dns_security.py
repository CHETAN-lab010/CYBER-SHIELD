import unittest
from cybershield.dns_security import analyze_dns_security


class TestDNSSecurity(unittest.TestCase):

    def test_secure_dns(self):
        data = {"records": {
            "SPF": ['"v=spf1 -all"'],
            "DMARC": ['"v=DMARC1; p=reject"'],
            "MX": ["10 mail.example.com."]
        }}
        result = analyze_dns_security(data)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["grade"], "A")

    def test_missing_spf_and_dmarc(self):
        result = analyze_dns_security({"records": {}})
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["grade"], "C")

    def test_monitoring_policy(self):
        data = {"records": {
            "SPF": ['"v=spf1 -all"'],
            "DMARC": ['"v=DMARC1; p=none"'],
            "MX": []
        }}
        result = analyze_dns_security(data)
        self.assertEqual(result["score"], 95)

    def test_invalid_spf_version(self):
        data = {"records": {
            "SPF": ['"invalid-spf"'],
            "DMARC": ['"v=DMARC1; p=reject"'],
            "MX": ["mail.example.com"]
        }}
        result = analyze_dns_security(data)
        self.assertEqual(result["score"], 85)

    def test_invalid_dmarc_policy(self):
        data = {"records": {
            "SPF": ['"v=spf1 -all"'],
            "DMARC": ['"v=DMARC1; p=invalid"'],
            "MX": ["mail.example.com"]
        }}
        result = analyze_dns_security(data)
        self.assertEqual(result["score"], 85)

    def test_spf_without_all_mechanism(self):
        data = {"records": {
            "SPF": ['"v=spf1 include:example.com"'],
            "DMARC": ['"v=DMARC1; p=reject"'],
            "MX": ["mail.example.com"]
        }}
        result = analyze_dns_security(data)
        self.assertEqual(result["score"], 95)


if __name__ == "__main__":
    unittest.main()
