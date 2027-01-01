"""Loopback-only, read-only audit history API."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from .history import load_history

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            payload = {"status": "ok", "service": "CYBER-SHIELD"}
            code = 200
        elif self.path == "/history":
            try:
                payload = {"history": load_history()}
                code = 200
            except (OSError, ValueError, json.JSONDecodeError):
                payload = {"error": "History unavailable"}
                code = 500
        else:
            payload = {"error": "Not found"}
            code = 404

        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.send_error(405, "Read-only API")

    def log_message(self, format, *args):
        pass

def run_server(host="127.0.0.1", port=8765):
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("API is restricted to localhost.")
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError("Port must be between 1024 and 65535.")
    server = HTTPServer(("127.0.0.1", port), Handler)
    print(f"Read-only API: http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    run_server()
