"""Passive public TLS certificate inspection."""
import socket
import ssl
import math
from datetime import datetime, timezone

def inspect_certificate(hostname: str, timeout: float = 5.0) -> dict:
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("A hostname is required.")
    hostname = hostname.strip().rstrip(".")
    if any(c in hostname for c in "/:@ ") or len(hostname) > 253:
        raise ValueError("Invalid hostname.")
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        raise ValueError("Timeout must be numeric.")
    if not math.isfinite(timeout) or not 0 < timeout <= 15:
        raise ValueError("Timeout must be between 0 and 15 seconds.")

    context = ssl.create_default_context()
    with socket.create_connection((hostname, 443), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as conn:
            cert = conn.getpeercert()
            expiry = ssl.cert_time_to_seconds(cert["notAfter"])
            days = int((expiry - datetime.now(timezone.utc).timestamp()) / 86400)
            return {
                "hostname": hostname,
                "tls_version": conn.version(),
                "issuer": dict(x[0] for x in cert.get("issuer", ())),
                "subject": dict(x[0] for x in cert.get("subject", ())),
                "not_before": cert.get("notBefore"),
                "not_after": cert.get("notAfter"),
                "days_until_expiry": days,
                "status": "valid" if days >= 0 else "expired",
            }
