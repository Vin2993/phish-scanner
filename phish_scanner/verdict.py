"""
Verdict Engine
Aggregates findings from all analyzers, calculates an overall
phishing score, and produces a final verdict.
"""


class VerdictEngine:
    """Evaluates all findings and produces a phishing verdict."""

    # Score thresholds
    MALICIOUS_THRESHOLD = 60
    SUSPICIOUS_THRESHOLD = 25

    def evaluate(self, findings):
        """
        Evaluate findings and return a verdict dictionary.

        Returns:
            {
                "verdict": "malicious" | "suspicious" | "clean",
                "score": int (0-100),
                "summary": str,
                "risk_factors": list[str],
                "severity_counts": dict,
            }
        """
        if not findings:
            return {
                "verdict": "clean",
                "score": 0,
                "summary": "No phishing indicators detected.",
                "risk_factors": [],
                "severity_counts": {},
            }

        # Calculate total score (capped at 100)
        total_score = min(100, sum(f.get("score", 0) for f in findings))

        # Count severities
        severity_counts = {}
        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # Collect risk factors (non-info findings)
        risk_factors = [
            f.get("indicator", "Unknown")
            for f in findings
            if f.get("severity") not in ("info",) and f.get("score", 0) > 0
        ]

        # Determine verdict
        if total_score >= self.MALICIOUS_THRESHOLD:
            verdict = "malicious"
            summary = (
                f"This email scored {total_score}/100 and shows strong indicators "
                f"of phishing. It should be quarantined and reported to the security team. "
                f"Do NOT click any links or open any attachments."
            )
        elif total_score >= self.SUSPICIOUS_THRESHOLD:
            verdict = "suspicious"
            summary = (
                f"This email scored {total_score}/100 and contains several suspicious "
                f"indicators. Exercise caution — verify the sender through an independent "
                f"channel before taking any action."
            )
        else:
            verdict = "clean"
            summary = (
                f"This email scored {total_score}/100 and shows minimal phishing "
                f"indicators. Standard caution still applies."
            )

        return {
            "verdict": verdict,
            "score": total_score,
            "summary": summary,
            "risk_factors": risk_factors,
            "severity_counts": severity_counts,
        }
