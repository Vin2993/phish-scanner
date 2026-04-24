"""
Analyzer: Reply-To Mismatch
Checks if the Reply-To address differs from the From address,
which is a common phishing technique to redirect responses.
"""

from phish_scanner.analyzers.base import BaseAnalyzer


class ReplyToAnalyzer(BaseAnalyzer):
    name = "Reply-To Analysis"
    description = "Checks for mismatched Reply-To headers"

    def analyze(self, email_data):
        findings = []

        from_addr = email_data.get("from_address", "").lower()
        from_domain = email_data.get("from_domain", "").lower()
        reply_to_addr = email_data.get("reply_to_address", "").lower()
        reply_to_domain = email_data.get("reply_to_domain", "").lower()

        if not reply_to_addr:
            return findings

        # Check 1: Reply-To address completely different from From
        if reply_to_addr and from_addr and reply_to_addr != from_addr:
            if reply_to_domain != from_domain:
                findings.append({
                    "analyzer": self.name,
                    "severity": "high",
                    "indicator": "Reply-To Domain Mismatch",
                    "description": (
                        f"Reply-To address ({reply_to_addr}) uses a different domain "
                        f"than the From address ({from_addr}). Attackers set a different "
                        f"Reply-To so that responses go to their mailbox instead of "
                        f"the spoofed sender."
                    ),
                    "evidence": (
                        f"From: {from_addr}, Reply-To: {reply_to_addr}"
                    ),
                    "score": 20,
                })
            else:
                findings.append({
                    "analyzer": self.name,
                    "severity": "low",
                    "indicator": "Reply-To Address Differs",
                    "description": (
                        f"Reply-To ({reply_to_addr}) differs from From ({from_addr}) "
                        f"but uses the same domain. This can be legitimate (e.g., "
                        f"no-reply addresses) but is worth noting."
                    ),
                    "evidence": (
                        f"From: {from_addr}, Reply-To: {reply_to_addr}"
                    ),
                    "score": 5,
                })

        # Check 2: Reply-To uses free email provider while From claims to be corporate
        free_providers = {
            "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
            "aol.com", "protonmail.com", "mail.com", "yandex.com",
            "gmx.com", "icloud.com",
        }

        if (reply_to_domain in free_providers and
                from_domain not in free_providers and from_domain):
            findings.append({
                "analyzer": self.name,
                "severity": "high",
                "indicator": "Free Email Reply-To",
                "description": (
                    f"From address claims to be from '{from_domain}' but Reply-To "
                    f"goes to a free email provider ({reply_to_domain}). Legitimate "
                    f"businesses do not route replies to free email accounts."
                ),
                "evidence": (
                    f"From domain: {from_domain}, Reply-To: {reply_to_addr}"
                ),
                "score": 20,
            })

        return findings
