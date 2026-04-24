"""
Analyzer: Email Header Anomalies
Checks for suspicious patterns in email headers including
mismatched domains, unusual routing, missing headers, and spoofing indicators.
"""

import re
from phish_scanner.analyzers.base import BaseAnalyzer


class HeaderAnalyzer(BaseAnalyzer):
    name = "Header Analysis"
    description = "Checks email headers for anomalies and spoofing indicators"

    def analyze(self, email_data):
        findings = []

        # Check 1: From display name vs actual email mismatch
        from_name = email_data.get("from_name", "").lower()
        from_addr = email_data.get("from_address", "").lower()
        from_domain = email_data.get("from_domain", "").lower()

        # Display name contains an email-like pattern different from actual address
        email_in_name = re.search(r'[\w.-]+@[\w.-]+', from_name)
        if email_in_name:
            name_email = email_in_name.group().lower()
            if name_email != from_addr:
                findings.append({
                    "analyzer": self.name,
                    "severity": "high",
                    "indicator": "Display Name Spoofing",
                    "description": (
                        f"The display name contains '{name_email}' but the actual "
                        f"sending address is '{from_addr}'. This is a classic spoofing "
                        f"technique to trick recipients into thinking the email is from "
                        f"a trusted sender."
                    ),
                    "evidence": f"From: {email_data.get('from', '')}",
                    "score": 30,
                })

        # Check 2: Display name impersonates known brands
        brand_keywords = [
            "microsoft", "apple", "google", "amazon", "paypal", "netflix",
            "facebook", "instagram", "linkedin", "twitter", "dropbox",
            "dhl", "fedex", "ups", "royal mail", "hermes",
            "hsbc", "barclays", "lloyds", "natwest", "revolut",
            "hmrc", "gov.uk", "nhs",
        ]
        for brand in brand_keywords:
            if brand in from_name and brand not in from_domain:
                findings.append({
                    "analyzer": self.name,
                    "severity": "high",
                    "indicator": "Brand Impersonation",
                    "description": (
                        f"Display name mentions '{brand}' but the sending domain "
                        f"is '{from_domain}', which does not belong to {brand}. "
                        f"This is likely a phishing attempt impersonating a trusted brand."
                    ),
                    "evidence": f"From: {email_data.get('from', '')}",
                    "score": 25,
                })
                break

        # Check 3: Missing critical headers
        missing = []
        if not email_data.get("message_id"):
            missing.append("Message-ID")
        if not email_data.get("date"):
            missing.append("Date")

        if missing:
            findings.append({
                "analyzer": self.name,
                "severity": "medium",
                "indicator": "Missing Headers",
                "description": (
                    f"Missing standard headers: {', '.join(missing)}. "
                    f"Legitimate mail servers typically include these headers. "
                    f"Their absence may indicate the email was crafted manually."
                ),
                "evidence": f"Missing: {', '.join(missing)}",
                "score": 10,
            })

        # Check 4: X-Mailer header analysis
        x_mailer = email_data.get("x_mailer", "")
        if x_mailer:
            suspicious_mailers = [
                "phpmailer", "swiftmailer", "king phisher",
                "gophish", "setoolkit", "emkei",
            ]
            for mailer in suspicious_mailers:
                if mailer in x_mailer.lower():
                    findings.append({
                        "analyzer": self.name,
                        "severity": "high",
                        "indicator": "Suspicious Mail Client",
                        "description": (
                            f"X-Mailer header contains '{x_mailer}', which is associated "
                            f"with phishing tools or mass-mailing software."
                        ),
                        "evidence": f"X-Mailer: {x_mailer}",
                        "score": 25,
                    })
                    break

        # Check 5: Received header hop analysis
        received = email_data.get("received_headers", [])
        if len(received) > 8:
            findings.append({
                "analyzer": self.name,
                "severity": "low",
                "indicator": "Excessive Mail Hops",
                "description": (
                    f"Email passed through {len(received)} mail servers. "
                    f"While not always malicious, excessive hops can indicate "
                    f"relay abuse or deliberate routing to obscure the origin."
                ),
                "evidence": f"Received headers: {len(received)} hops",
                "score": 5,
            })

        # Check 6: Return-Path mismatch
        return_domain = email_data.get("return_path_domain", "").lower()
        if return_domain and from_domain and return_domain != from_domain:
            findings.append({
                "analyzer": self.name,
                "severity": "medium",
                "indicator": "Return-Path Mismatch",
                "description": (
                    f"Return-Path domain '{return_domain}' does not match "
                    f"From domain '{from_domain}'. This can indicate the email "
                    f"was sent through a different infrastructure than claimed."
                ),
                "evidence": (
                    f"From domain: {from_domain}, "
                    f"Return-Path domain: {return_domain}"
                ),
                "score": 15,
            })

        return findings
