"""
Analyzer: Attachment Analysis
Checks email attachments for suspicious file types, double extensions,
and potentially malicious payloads.
"""

from phish_scanner.analyzers.base import BaseAnalyzer


DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".ps1", ".psm1", ".msi", ".msp", ".mst",
    ".cpl", ".hta", ".inf", ".reg",
    ".dll", ".sys", ".drv",
    ".lnk",
}

MACRO_EXTENSIONS = {
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".dotm", ".xltm", ".potm",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img",
}


class AttachmentAnalyzer(BaseAnalyzer):
    name = "Attachment Analysis"
    description = "Checks attachments for malicious file types and patterns"

    def analyze(self, email_data):
        findings = []
        attachments = email_data.get("attachments", [])

        if not attachments:
            return findings

        for att in attachments:
            filename = att.get("filename", "unnamed")
            ext = att.get("extension", "").lower()
            content_type = att.get("content_type", "")

            # Check 1: Dangerous executable extensions
            if ext in DANGEROUS_EXTENSIONS:
                findings.append({
                    "analyzer": self.name,
                    "severity": "critical",
                    "indicator": "Dangerous File Type",
                    "description": (
                        f"Attachment '{filename}' has a dangerous extension ({ext}). "
                        f"This file type can execute code on the victim's machine. "
                        f"Legitimate emails rarely contain executable attachments."
                    ),
                    "evidence": f"Filename: {filename}, Type: {content_type}",
                    "score": 35,
                })

            # Check 2: Macro-enabled Office documents
            elif ext in MACRO_EXTENSIONS:
                findings.append({
                    "analyzer": self.name,
                    "severity": "high",
                    "indicator": "Macro-Enabled Document",
                    "description": (
                        f"Attachment '{filename}' is a macro-enabled Office document. "
                        f"Macros can execute malicious code when opened. This is one of "
                        f"the most common malware delivery methods via email."
                    ),
                    "evidence": f"Filename: {filename}, Type: {content_type}",
                    "score": 25,
                })

            # Check 3: Archive files (may contain hidden malware)
            elif ext in ARCHIVE_EXTENSIONS:
                findings.append({
                    "analyzer": self.name,
                    "severity": "medium",
                    "indicator": "Archive Attachment",
                    "description": (
                        f"Attachment '{filename}' is an archive file. Attackers use "
                        f"archives to bypass email security scanners by hiding malicious "
                        f"files inside compressed containers, sometimes password-protected."
                    ),
                    "evidence": f"Filename: {filename}, Type: {content_type}",
                    "score": 15,
                })

            # Check 4: Double extension (e.g., invoice.pdf.exe)
            parts = filename.rsplit(".", 2)
            if len(parts) >= 3:
                real_ext = f".{parts[-1].lower()}"
                fake_ext = f".{parts[-2].lower()}"
                findings.append({
                    "analyzer": self.name,
                    "severity": "critical",
                    "indicator": "Double Extension",
                    "description": (
                        f"Attachment '{filename}' uses a double extension. "
                        f"It appears to be a '{fake_ext}' file but is actually "
                        f"a '{real_ext}' file. This is a well-known social engineering "
                        f"technique to disguise executable files."
                    ),
                    "evidence": f"Filename: {filename}",
                    "score": 35,
                })

            # Check 5: Content-Type mismatch
            if ext in (".pdf",) and "pdf" not in content_type.lower():
                findings.append({
                    "analyzer": self.name,
                    "severity": "high",
                    "indicator": "Content-Type Mismatch",
                    "description": (
                        f"Attachment '{filename}' claims to be a PDF but the "
                        f"Content-Type is '{content_type}'. This mismatch suggests "
                        f"the file may be disguised."
                    ),
                    "evidence": f"Filename: {filename}, Content-Type: {content_type}",
                    "score": 20,
                })

        return findings
