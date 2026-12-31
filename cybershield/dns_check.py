"""Passive DNS information checks for authorized security audits."""

import socket


def check_dns(domain: str) -> dict:
    """Retrieve public DNS resolution information."""
    domain = domain.strip().lower()

    if not domain or "/" in domain or "://" in domain:
        raise ValueError("Enter a valid domain name, not a URL.")

    try:
        results = socket.getaddrinfo(
            domain,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )

        addresses = sorted({
            result[4][0]
            for result in results
        })

        return {
            "domain": domain,
            "resolved": bool(addresses),
            "ip_addresses": addresses,
            "status": "success" if addresses else "no_records",
        }

    except socket.gaierror:
        return {
            "domain": domain,
            "resolved": False,
            "ip_addresses": [],
            "status": "lookup_failed",
        }
