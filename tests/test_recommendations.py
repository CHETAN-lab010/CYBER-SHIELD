import unittest

from cybershield.recommendations import generate_dns_recommendations


class TestDNSRecommendations(unittest.TestCase):

    def test_missing_records(self):
        data = {
            "findings": [
                {"check": "SPF", "message": "No SPF record detected."},
                {"check": "DMARC", "message": "No DMARC record detected."},
                {"check": "MX", "message": "No MX record detected."}
            ]
        }

        result = generate_dns_recommendations(data)
        self.assertEqual(len(result), 3)

    def test_secure_dns(self):
        data = {
            "findings": [
                {"check": "SPF", "message": "SPF record detected with an all mechanism."},
                {"check": "DMARC", "message": "DMARC reject policy detected."}
            ]
        }

        result = generate_dns_recommendations(data)
        self.assertEqual(result, [])

    def test_monitoring_policy(self):
        data = {
            "findings": [
                {"check": "DMARC", "message": "DMARC monitoring policy detected."}
            ]
        }

        result = generate_dns_recommendations(data)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["priority"], "LOW")

    def test_empty_findings(self):
        self.assertEqual(
            generate_dns_recommendations({"findings": []}),
            []
        )


if __name__ == "__main__":
    unittest.main()
