"""
Analyzer: Email Content / Body Analysis
Checks the email body for common phishing language patterns,
urgency tactics, and social engineering indicators.
"""

import re
from phish_scanner.analyzers.base import BaseAnalyzer


URGENCY_PHRASES = [
    r"immediate(?:ly)?[\s\-]action",
    r"account.{0,20}suspend",
    r"account.{0,20}terminat",
    r"account.{0,20}locked",
    r"account.{0,20}disabled",
    r"account.{0,20}restricted",
    r"verify.{0,15}(?:your|the)\s+account",
    r"confirm.{0,15}(?:your|the)\s+(?:identity|account|details)",
    r"within\s+\d+\s+(?:hour|day|minute)",
    r"urgent(?:ly)?",
    r"act\s+now",
    r"(?:click|tap).{0,15}(?:here|below|link|button)",
    r"failure\s+to\s+(?:respond|comply|verify)",
    r"your\s+account\s+(?:has\s+been|will\s+be)",
    r"unauthori[sz]ed\s+(?:access|activity|transaction)",
    r"suspicious\s+(?:activity|login|sign[\s-]?in)",
    r"security\s+alert",
    r"unusual\s+(?:activity|sign[\s-]?in)",
    r"limited\s+time",
    r"expires?\s+(?:today|soon|in\s+\d+)",
]

CREDENTIAL_PHRASES = [
    r"(?:enter|provide|confirm|verify|update).{0,20}password",
    r"(?:enter|provide|confirm|verify|update).{0,20}credentials",
    r"(?:enter|provide|confirm|verify|update).{0,20}(?:credit\s+card|card\s+number)",
    r"(?:enter|provide|confirm|verify|update).{0,20}(?:social\s+security|ssn|national\s+insurance)",
    r"(?:enter|provide|confirm|verify|update).{0,20}(?:bank\s+account|sort\s+code|routing\s+number)",
    r"(?:enter|provide|confirm|verify|update).{0,20}(?:pin|cvv|security\s+code)",
    r"log[\s\-]?in.{0,20}(?:details|information|credentials)",
]

THREAT_PHRASES = [
    r"legal\s+action",
    r"law\s+enforcement",
    r"criminal\s+investigation",
    r"warrant",
    r"arrest",
    r"fine\s+of\s+\$?\£?\d+",
    r"penalty",
    r"prosecution",
]

REWARD_PHRASES = [
    r"(?:you(?:'ve|.have))?\s*won",
    r"congratulations",
    r"prize",
    r"lottery",
    r"inheritance",
    r"million\s+(?:dollar|pound|euro)",
    r"unclaimed\s+(?:fund|money|package)",
    r"beneficiary",
]


class ContentAnalyzer(BaseAnalyzer):
    name = "Content Analysis"
    description = "Checks email body for phishing language and social engineering patterns"

    def analyze(self, email_data):
        findings = []

        # Combine text and HTML body for analysis
        body = (email_data.get("body_text", "") + " " + email_data.get("body_html", "")).lower()

        if not body.strip():
            return findings

        # Check 1: Urgency / pressure language
        urgency_matches = []
        for pattern in URGENCY_PHRASES:
            matches = re.findall(pattern, body, re.IGNORECASE)
            urgency_matches.extend(matches)

        if urgency_matches:
            severity = "high" if len(urgency_matches) >= 3 else "medium"
            findings.append({
                "analyzer": self.name,
                "severity": severity,
                "indicator": "Urgency / Pressure Language",
                "description": (
                    f"Email contains {len(urgency_matches)} urgency/pressure phrase(s): "
                    f"'{', '.join(urgency_matches[:5])}'. Phishing emails commonly "
                    f"create a false sense of urgency to pressure recipients into "
                    f"acting without thinking."
                ),
                "evidence": "; ".join(urgency_matches[:5]),
                "score": min(20, len(urgency_matches) * 7),
            })

        # Check 2: Credential harvesting language
        cred_matches = []
        for pattern in CREDENTIAL_PHRASES:
            matches = re.findall(pattern, body, re.IGNORECASE)
            cred_matches.extend(matches)

        if cred_matches:
            findings.append({
                "analyzer": self.name,
                "severity": "high",
                "indicator": "Credential Harvesting Language",
                "description": (
                    f"Email asks the recipient to provide sensitive information: "
                    f"'{', '.join(cred_matches[:3])}'. Legitimate organisations "
                    f"never ask for passwords or sensitive details via email."
                ),
                "evidence": "; ".join(cred_matches[:3]),
                "score": 25,
            })

        # Check 3: Threat language
        threat_matches = []
        for pattern in THREAT_PHRASES:
            matches = re.findall(pattern, body, re.IGNORECASE)
            threat_matches.extend(matches)

        if threat_matches:
            findings.append({
                "analyzer": self.name,
                "severity": "medium",
                "indicator": "Threatening Language",
                "description": (
                    f"Email contains threatening language: "
                    f"'{', '.join(threat_matches[:3])}'. Phishing emails use threats "
                    f"of legal action or penalties to create fear and urgency."
                ),
                "evidence": "; ".join(threat_matches[:3]),
                "score": 15,
            })

        # Check 4: Too-good-to-be-true / reward language
        reward_matches = []
        for pattern in REWARD_PHRASES:
            matches = re.findall(pattern, body, re.IGNORECASE)
            reward_matches.extend(matches)

        if reward_matches:
            findings.append({
                "analyzer": self.name,
                "severity": "high",
                "indicator": "Reward / Prize Scam Language",
                "description": (
                    f"Email contains prize/reward language: "
                    f"'{', '.join(reward_matches[:3])}'. Unsolicited emails "
                    f"promising prizes, lottery wins, or large sums of money "
                    f"are almost always scams."
                ),
                "evidence": "; ".join(reward_matches[:3]),
                "score": 25,
            })

        # Check 5: Generic greeting
        generic_greetings = re.findall(
            r"dear\s+(?:customer|user|client|member|account\s+holder|valued|sir|madam)",
            body, re.IGNORECASE
        )
        if generic_greetings:
            findings.append({
                "analyzer": self.name,
                "severity": "low",
                "indicator": "Generic Greeting",
                "description": (
                    f"Email uses a generic greeting ('{generic_greetings[0].strip()}'). "
                    f"Legitimate organisations typically address you by name. "
                    f"Generic greetings suggest a mass phishing campaign."
                ),
                "evidence": generic_greetings[0].strip(),
                "score": 5,
            })

        # Check 6: Hidden text / zero-width characters
        zero_width = re.findall(r'[\u200b\u200c\u200d\u2060\ufeff]', body)
        if zero_width:
            findings.append({
                "analyzer": self.name,
                "severity": "medium",
                "indicator": "Hidden / Zero-Width Characters",
                "description": (
                    f"Email contains {len(zero_width)} zero-width or invisible "
                    f"characters. These are used to bypass spam filters and keyword "
                    f"detection by breaking up suspicious words."
                ),
                "evidence": f"{len(zero_width)} zero-width characters found",
                "score": 15,
            })

        return findings
