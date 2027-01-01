import json
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path
from http.server import HTTPServer
from urllib.request import urlopen, Request
from urllib.error import HTTPError

from cybershield.config import validate_timeout, validate_target
from cybershield.history import save_result, load_history
from cybershield.api import run_server, Handler
from cybershield.tls_intelligence import inspect_certificate
from cybershield.severity import classify_finding


class TestV5Features(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True
        )
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_valid_tls_is_pass(self):
        finding = {"name": "TLS certificate", "status": "pass"}
        self.assertEqual(classify_finding(finding), "LOW")

    def test_warning_tls_is_not_low(self):
        finding = {"name": "TLS certificate", "status": "warning"}
        self.assertEqual(classify_finding(finding), "HIGH")

    def test_tls_rejects_nan_timeout_before_network(self):
        with patch("cybershield.tls_intelligence.socket.create_connection") as connect:
            with self.assertRaises(ValueError):
                inspect_certificate("example.com", float("nan"))
            connect.assert_not_called()

    def test_tls_rejects_infinite_timeout_before_network(self):
        with patch("cybershield.tls_intelligence.socket.create_connection") as connect:
            with self.assertRaises(ValueError):
                inspect_certificate("example.com", float("inf"))
            connect.assert_not_called()

    def test_tls_rejects_invalid_hostname_before_network(self):
        with patch("cybershield.tls_intelligence.socket.create_connection") as connect:
            with self.assertRaises(ValueError):
                inspect_certificate("https://example.com")
            connect.assert_not_called()

    def test_timeout_valid(self):
        self.assertEqual(validate_timeout(10), 10.0)

    def test_timeout_invalid(self):
        with self.assertRaises(ValueError):
            validate_timeout(100)

    def test_timeout_rejects_nan(self):
        with self.assertRaises(ValueError):
            validate_timeout(float("nan"))

    def test_timeout_rejects_infinity(self):
        with self.assertRaises(ValueError):
            validate_timeout(float("inf"))

    def test_target_valid(self):
        self.assertEqual(
            validate_target("example.com"),
            "https://example.com"
        )

    def test_target_invalid(self):
        with self.assertRaises(ValueError):
            validate_target("ftp://example.com")

    def test_history_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"
            save_result({"target": "https://example.com"}, path)
            rows = load_history(path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(
                rows[0]["result"]["target"],
                "https://example.com"
            )

    def test_api_health_endpoint(self):
        with urlopen(self.base_url + "/health", timeout=3) as response:
            data = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertEqual(data["status"], "ok")

    def test_api_history_endpoint(self):
        sample = [
            {
                "saved_at": "2027-01-01T12:00:00+00:00",
                "result": {"target": "https://example.com"}
            }
        ]
        with patch("cybershield.api.load_history", return_value=sample):
            with urlopen(self.base_url + "/history", timeout=3) as response:
                data = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(data["history"], sample)

    def test_api_unknown_endpoint(self):
        with self.assertRaises(HTTPError) as error:
            urlopen(self.base_url + "/unknown", timeout=3)
        self.assertEqual(error.exception.code, 404)
        error.exception.close()

    def test_api_rejects_post(self):
        request = Request(
            self.base_url + "/history",
            data=b"{}",
            method="POST"
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        self.assertEqual(error.exception.code, 405)
        error.exception.close()

    def test_api_rejects_non_local_host(self):
        with self.assertRaises(ValueError):
            run_server(host="0.0.0.0")


if __name__ == "__main__":
    unittest.main()
