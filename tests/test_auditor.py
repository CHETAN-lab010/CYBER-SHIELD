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
