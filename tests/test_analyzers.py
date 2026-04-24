"""
Tests for phish-scanner analysis engine.
Run with: python -m pytest tests/ -v
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phish_scanner.parser import EmailParser
from phish_scanner.analyzers.header_analyzer import HeaderAnalyzer
from phish_scanner.analyzers.spf_dkim_analyzer import SPFDKIMAnalyzer
from phish_scanner.analyzers.url_analyzer import URLAnalyzer
from phish_scanner.analyzers.attachment_analyzer import AttachmentAnalyzer
from phish_scanner.analyzers.content_analyzer import ContentAnalyzer
from phish_scanner.analyzers.reply_to_analyzer import ReplyToAnalyzer
from phish_scanner.verdict import VerdictEngine


class TestEmailParser:
    def test_parse_phishing_email(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        assert data is not None
        assert "microsfot-secure.xyz" in data["from"]
        assert data["subject"] != ""
        assert len(data["urls"]) > 0

    def test_parse_legitimate_email(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/02_legitimate_github.eml")
        assert data is not None
        assert "github.com" in data["from"]

    def test_parse_lottery_scam(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/03_lottery_scam.eml")
        assert data is not None
        assert "reply_to_address" in data

    def test_extract_urls(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        assert any("microsfot-secure.xyz" in url for url in data["urls"])

    def test_extract_attachments(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        assert len(data["attachments"]) > 0
        assert data["attachments"][0]["filename"] == "Account_Verification_Form.xlsm"


class TestHeaderAnalyzer:
    def test_detects_return_path_mismatch(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = HeaderAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Return-Path Mismatch" in indicators

    def test_detects_suspicious_mailer(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = HeaderAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Suspicious Mail Client" in indicators

    def test_clean_email_fewer_findings(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/02_legitimate_github.eml")
        analyzer = HeaderAnalyzer()
        findings = analyzer.analyze(data)
        high_findings = [f for f in findings if f["severity"] in ("high", "critical")]
        assert len(high_findings) == 0


class TestSPFDKIMAnalyzer:
    def test_detects_spf_fail(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = SPFDKIMAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert any("SPF" in i and "FAIL" in i for i in indicators)

    def test_detects_dmarc_fail(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = SPFDKIMAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "DMARC FAIL" in indicators

    def test_detects_spf_pass(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/02_legitimate_github.eml")
        analyzer = SPFDKIMAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "SPF PASS" in indicators

    def test_detects_dkim_pass(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/02_legitimate_github.eml")
        analyzer = SPFDKIMAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "DKIM PASS" in indicators


class TestURLAnalyzer:
    def test_detects_suspicious_tld(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = URLAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert any("Suspicious TLD" in i for i in indicators)

    def test_detects_excessive_subdomains(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/04_dhl_phish.eml")
        analyzer = URLAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Excessive Subdomains" in indicators


class TestAttachmentAnalyzer:
    def test_detects_macro_document(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = AttachmentAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Macro-Enabled Document" in indicators

    def test_detects_double_extension(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/04_dhl_phish.eml")
        analyzer = AttachmentAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Double Extension" in indicators

    def test_detects_dangerous_exe(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/04_dhl_phish.eml")
        analyzer = AttachmentAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Dangerous File Type" in indicators


class TestContentAnalyzer:
    def test_detects_urgency_language(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = ContentAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert any("Urgency" in i for i in indicators)

    def test_detects_generic_greeting(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = ContentAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Generic Greeting" in indicators

    def test_detects_credential_harvesting(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = ContentAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Credential Harvesting Language" in indicators

    def test_detects_lottery_scam(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/03_lottery_scam.eml")
        analyzer = ContentAnalyzer()
        findings = analyzer.analyze(data)
        indicators = [f["indicator"] for f in findings]
        assert "Reward / Prize Scam Language" in indicators


class TestReplyToAnalyzer:
    def test_detects_free_email_reply(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        analyzer = ReplyToAnalyzer()
        findings = analyzer.analyze(data)
        assert len(findings) > 0

    def test_no_finding_when_no_reply_to(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/02_legitimate_github.eml")
        analyzer = ReplyToAnalyzer()
        findings = analyzer.analyze(data)
        assert len(findings) == 0


class TestVerdictEngine:
    def test_malicious_verdict_for_phish(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/01_microsoft_phish.eml")
        all_findings = []
        for cls in [HeaderAnalyzer, SPFDKIMAnalyzer, URLAnalyzer,
                    AttachmentAnalyzer, ContentAnalyzer, ReplyToAnalyzer]:
            all_findings.extend(cls().analyze(data))
        verdict = VerdictEngine().evaluate(all_findings)
        assert verdict["verdict"] == "malicious"
        assert verdict["score"] >= 60

    def test_clean_verdict_for_legit(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/02_legitimate_github.eml")
        all_findings = []
        for cls in [HeaderAnalyzer, SPFDKIMAnalyzer, URLAnalyzer,
                    AttachmentAnalyzer, ContentAnalyzer, ReplyToAnalyzer]:
            all_findings.extend(cls().analyze(data))
        verdict = VerdictEngine().evaluate(all_findings)
        assert verdict["verdict"] == "clean"
        assert verdict["score"] < 25

    def test_lottery_scam_flagged(self):
        parser = EmailParser()
        data = parser.parse("sample_emails/03_lottery_scam.eml")
        all_findings = []
        for cls in [HeaderAnalyzer, SPFDKIMAnalyzer, URLAnalyzer,
                    AttachmentAnalyzer, ContentAnalyzer, ReplyToAnalyzer]:
            all_findings.extend(cls().analyze(data))
        verdict = VerdictEngine().evaluate(all_findings)
        assert verdict["verdict"] in ("malicious", "suspicious")


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
