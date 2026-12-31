import unittest
from cybershield.auditor import normalize_url

class TestAuditor(unittest.TestCase):
    def test_https(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")

    def test_valid_url(self):
        self.assertEqual(normalize_url("https://example.com"), "https://example.com")

    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.com")

    def test_credentials(self):
        with self.assertRaises(ValueError):
            normalize_url("https://user:pass@example.com")

if __name__ == "__main__":
    unittest.main()


class TestDNS(unittest.TestCase):
    def test_dns_resolves_domain(self):
        from cybershield.dns_check import check_dns
        result = check_dns("example.com")
        self.assertEqual(result["domain"], "example.com")
        self.assertTrue(result["resolved"])
        self.assertGreater(len(result["ip_addresses"]), 0)

    def test_dns_rejects_url(self):
        from cybershield.dns_check import check_dns
        with self.assertRaises(ValueError):
            check_dns("https://example.com")

    def test_dns_rejects_empty_domain(self):
        from cybershield.dns_check import check_dns
        with self.assertRaises(ValueError):
            check_dns("")
