"""
Analyzer: SPF, DKIM, and DMARC Verification
Checks email authentication headers for failures that indicate spoofing.
"""

import re
from phish_scanner.analyzers.base import BaseAnalyzer


class SPFDKIMAnalyzer(BaseAnalyzer):
    name = "SPF/DKIM/DMARC Analysis"
    description = "Checks email authentication mechanisms for spoofing indicators"

    def analyze(self, email_data):
        findings = []

        auth_results = email_data.get("auth_results", "").lower()
        spf_received = email_data.get("spf_received", "").lower()
        dkim_sig = email_data.get("dkim_signature", "")

        # ---- SPF Check ----
        spf_status = self._extract_result(auth_results, "spf")
        if not spf_status:
            spf_status = self._extract_spf_received(spf_received)

        if spf_status in ("fail", "softfail"):
            findings.append({
                "analyzer": self.name,
                "severity": "high",
                "indicator": f"SPF {spf_status.upper()}",
                "description": (
                    f"SPF validation returned '{spf_status}'. This means the sending "
                    f"server is NOT authorised to send email for this domain. "
                    f"This is a strong indicator of email spoofing."
                ),
                "evidence": self._get_spf_evidence(auth_results, spf_received),
                "score": 25,
            })
        elif spf_status == "none":
            findings.append({
                "analyzer": self.name,
                "severity": "medium",
                "indicator": "No SPF Record",
                "description": (
                    "No SPF record was found for the sending domain. "
                    "Without SPF, there is no way to verify the sender's identity. "
                    "Legitimate organisations typically publish SPF records."
                ),
                "evidence": self._get_spf_evidence(auth_results, spf_received),
                "score": 10,
            })
        elif spf_status == "pass":
            findings.append({
                "analyzer": self.name,
                "severity": "info",
                "indicator": "SPF PASS",
                "description": "SPF validation passed — sending server is authorised.",
                "evidence": self._get_spf_evidence(auth_results, spf_received),
                "score": 0,
            })

        # ---- DKIM Check ----
        dkim_status = self._extract_result(auth_results, "dkim")

        if dkim_status == "fail":
            findings.append({
                "analyzer": self.name,
                "severity": "high",
                "indicator": "DKIM FAIL",
                "description": (
                    "DKIM signature validation failed. The email's content or headers "
                    "may have been tampered with in transit, or the signature was forged."
                ),
                "evidence": f"DKIM result: {dkim_status}",
                "score": 25,
            })
        elif not dkim_sig and dkim_status != "pass":
            findings.append({
                "analyzer": self.name,
                "severity": "medium",
                "indicator": "No DKIM Signature",
                "description": (
                    "No DKIM signature was found. DKIM provides cryptographic proof "
                    "that the email content hasn't been modified. Most legitimate "
                    "organisations sign their emails with DKIM."
                ),
                "evidence": "DKIM-Signature header absent",
                "score": 10,
            })
        elif dkim_status == "pass":
            findings.append({
                "analyzer": self.name,
                "severity": "info",
                "indicator": "DKIM PASS",
                "description": "DKIM signature is valid — email integrity confirmed.",
                "evidence": f"DKIM result: {dkim_status}",
                "score": 0,
            })

        # ---- DMARC Check ----
        dmarc_status = self._extract_result(auth_results, "dmarc")

        if dmarc_status == "fail":
            findings.append({
                "analyzer": self.name,
                "severity": "critical",
                "indicator": "DMARC FAIL",
                "description": (
                    "DMARC validation failed. This means the email failed both SPF "
                    "and DKIM alignment checks. The sending domain's policy indicates "
                    "this email should NOT be trusted. This is a very strong spoofing indicator."
                ),
                "evidence": f"DMARC result: {dmarc_status}",
                "score": 35,
            })
        elif dmarc_status == "pass":
            findings.append({
                "analyzer": self.name,
                "severity": "info",
                "indicator": "DMARC PASS",
                "description": "DMARC validation passed — domain alignment confirmed.",
                "evidence": f"DMARC result: {dmarc_status}",
                "score": 0,
            })

        return findings

    def _extract_result(self, auth_results, mechanism):
        """Extract result for a specific mechanism from Authentication-Results."""
        if not auth_results:
            return ""
        pattern = re.compile(
            rf'{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)',
            re.IGNORECASE
        )
        match = pattern.search(auth_results)
        return match.group(1).lower() if match else ""

    def _extract_spf_received(self, spf_received):
        """Extract SPF result from Received-SPF header."""
        if not spf_received:
            return ""
        for status in ("pass", "fail", "softfail", "neutral", "none"):
            if status in spf_received:
                return status
        return ""

    def _get_spf_evidence(self, auth_results, spf_received):
        """Get the best SPF evidence string."""
        if spf_received:
            return f"Received-SPF: {spf_received[:200]}"
        if auth_results:
            return f"Authentication-Results: {auth_results[:200]}"
        return "No SPF headers found"
