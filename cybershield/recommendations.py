"""Defensive DNS security recommendations."""


def generate_dns_recommendations(dns_security: dict) -> list:
    recommendations = []

    for finding in dns_security.get("findings", []):
        check = finding.get("check", "").upper()
        message = finding.get("message", "").lower()

        if check == "SPF":
            if "no spf" in message:
                recommendations.append({
                    "check": "SPF",
                    "priority": "MEDIUM",
                    "recommendation": (
                        "Review authorized email senders and publish "
                        "an SPF record using your email provider's guidance."
                    )
                })
            elif "invalid" in message:
                recommendations.append({
                    "check": "SPF",
                    "priority": "MEDIUM",
                    "recommendation": (
                        "Review SPF syntax and check that only one "
                        "SPF record is published."
                    )
                })
            elif "no recognized all" in message:
                recommendations.append({
                    "check": "SPF",
                    "priority": "LOW",
                    "recommendation": (
                        "Review the SPF all mechanism after confirming "
                        "all legitimate email senders."
                    )
                })

        elif check == "DMARC":
            if "no dmarc" in message:
                recommendations.append({
                    "check": "DMARC",
                    "priority": "MEDIUM",
                    "recommendation": (
                        "Configure DMARC according to your email "
                        "provider's documentation. Begin with monitoring."
                    )
                })
            elif "invalid" in message or "missing or unrecognized" in message:
                recommendations.append({
                    "check": "DMARC",
                    "priority": "MEDIUM",
                    "recommendation": (
                        "Review DMARC version, policy syntax and "
                        "reporting configuration."
                    )
                })
            elif "monitoring policy" in message:
                recommendations.append({
                    "check": "DMARC",
                    "priority": "LOW",
                    "recommendation": (
                        "Review DMARC aggregate reports before considering "
                        "a stricter email authentication policy."
                    )
                })

        elif check == "MX" and "no mx" in message:
            recommendations.append({
                "check": "MX",
                "priority": "INFO",
                "recommendation": (
                    "If this domain should receive email, verify its "
                    "MX records with the email provider."
                )
            })

    return recommendations
