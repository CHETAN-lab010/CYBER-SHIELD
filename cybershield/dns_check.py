"""Passive DNS intelligence checks."""

import socket
import dns.resolver
import dns.exception


def check_dns(domain: str) -> dict:
    """Retrieve public DNS records for a domain."""

    domain = domain.strip().lower().rstrip(".")

    if not domain or "/" in domain or "://" in domain or " " in domain:
        raise ValueError("Enter a valid domain name, not a URL.")

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = 3
    resolver.lifetime = 5

    records = {}

    def lookup(name, record_type):
        try:
            answers = resolver.resolve(name, record_type)
            return [answer.to_text() for answer in answers]
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            return []

    try:
        addresses = sorted({
            result[4][0]
            for result in socket.getaddrinfo(
                domain, None, type=socket.SOCK_STREAM
            )
        })
    except socket.gaierror:
        addresses = []

    records["MX"] = lookup(domain, "MX")
    records["NS"] = lookup(domain, "NS")
    records["TXT"] = lookup(domain, "TXT")
    records["SPF"] = [
        item for item in records["TXT"]
        if "v=spf1" in item.lower()
    ]
    records["DMARC"] = lookup("_dmarc." + domain, "TXT")

    return {
        "domain": domain,
        "resolved": bool(addresses),
        "ip_addresses": addresses,
        "records": records,
        "status": "success" if addresses else "lookup_failed",
    }
