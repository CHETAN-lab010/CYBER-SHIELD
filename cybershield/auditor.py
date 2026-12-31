import ssl
import socket
import urllib.request
import urllib.error
from urllib.parse import urlparse
from datetime import datetime, timezone

HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "MIME protection",
    "referrer-policy": "Referrer policy",
    "permissions-policy": "Permissions policy",
}

def normalize_url(url):
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Invalid website URL")
    if p.username or p.password:
        raise ValueError("Embedded credentials are not allowed")
    return url

def audit(url, timeout=10):
    url = normalize_url(url)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "CYBER-SHIELD/1.0"},
    )
    try:
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context())
        )
        with opener.open(request, timeout=timeout) as response:
            headers = response.headers
            final_url = response.geturl()
            status_code = response.status
    except urllib.error.HTTPError as exc:
        headers = exc.headers
        final_url = exc.geturl()
        status_code = exc.code
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return {"status": "error", "error": str(exc), "findings": []}

    https = urlparse(final_url).scheme == "https"
    findings = [{
        "name": "HTTPS",
        "status": "pass" if https else "warning",
        "details": "HTTPS active" if https else "HTTPS not active"
    }]

    for key, name in HEADERS.items():
        present = headers.get(key) is not None
        if key == "strict-transport-security" and not https:
            present = False
        findings.append({
            "name": name,
            "status": "pass" if present else "warning",
            "details": "Header detected" if present else "Header not detected"
        })

    frame = bool(headers.get("X-Frame-Options")) or \
        "frame-ancestors" in (headers.get("Content-Security-Policy") or "").lower()

    findings.append({
        "name": "Frame protection",
        "status": "pass" if frame else "warning",
        "details": "Frame protection detected" if frame else "No frame protection signal detected"
    })

    for index, cookie in enumerate(headers.get_all("Set-Cookie") or [], 1):
        lower = cookie.lower()
        missing = [
            flag for flag in ("secure", "httponly", "samesite=")
            if flag not in lower
        ]
        findings.append({
            "name": f"Cookie #{index}",
            "status": "warning" if missing else "pass",
            "details": "Missing: " + ", ".join(missing) if missing else "Common flags present"
        })

    tls = {"status": "warning", "message": "TLS check unavailable"}
    host = urlparse(final_url).hostname
    if host and https:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as secure:
                    cert = secure.getpeercert()
                    expiry = ssl.cert_time_to_seconds(cert["notAfter"])
                    days = int((expiry - datetime.now(timezone.utc).timestamp()) / 86400)
                    tls = {
                        "status": "pass" if days >= 0 else "warning",
                        "message": f"{secure.version()}, {days} days until certificate expiry"
                    }
        except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
            tls = {"status": "warning", "message": type(exc).__name__}

    findings.append({
        "name": "TLS certificate",
        "status": tls["status"],
        "details": tls["message"]
    })

    return {
        "tool": "CYBER-SHIELD",
        "version": "1.0.0",
        "target": url,
        "final_url": final_url,
        "http_status": status_code,
        "status": "complete",
        "findings": findings,
        "summary": {
            "passed": sum(f["status"] == "pass" for f in findings),
            "warnings": sum(f["status"] == "warning" for f in findings),
            "total": len(findings)
        },
        "note": "Passive checks only. Findings need human review."
    }
