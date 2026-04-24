"""
Email Parser
Parses .eml files into structured dictionaries with headers, body, URLs,
attachments, and authentication results.
"""

import email
import email.policy
import re
from email import utils as email_utils
from datetime import datetime


class EmailParser:
    """Parses .eml files into structured data for analysis."""

    def parse(self, filepath):
        """Parse an .eml file and return a structured dictionary."""
        try:
            with open(filepath, "rb") as f:
                msg = email.message_from_binary_file(f, policy=email.policy.default)
        except Exception as e:
            print(f"[ERROR] Failed to parse {filepath}: {e}")
            return None

        data = {
            "filepath": filepath,
            "subject": msg.get("Subject", ""),
            "from": msg.get("From", ""),
            "to": msg.get("To", ""),
            "cc": msg.get("Cc", ""),
            "reply_to": msg.get("Reply-To", ""),
            "return_path": msg.get("Return-Path", ""),
            "date": msg.get("Date", ""),
            "message_id": msg.get("Message-ID", ""),
            "x_mailer": msg.get("X-Mailer", ""),
            "content_type": msg.get_content_type(),
        }

        # Parse the From address
        from_name, from_addr = email_utils.parseaddr(data["from"])
        data["from_name"] = from_name
        data["from_address"] = from_addr
        data["from_domain"] = from_addr.split("@")[1] if "@" in from_addr else ""

        # Parse Reply-To
        if data["reply_to"]:
            _, reply_addr = email_utils.parseaddr(data["reply_to"])
            data["reply_to_address"] = reply_addr
            data["reply_to_domain"] = reply_addr.split("@")[1] if "@" in reply_addr else ""
        else:
            data["reply_to_address"] = ""
            data["reply_to_domain"] = ""

        # Parse Return-Path
        if data["return_path"]:
            _, return_addr = email_utils.parseaddr(data["return_path"])
            data["return_path_address"] = return_addr
            data["return_path_domain"] = return_addr.split("@")[1] if "@" in return_addr else ""
        else:
            data["return_path_address"] = ""
            data["return_path_domain"] = ""

        # Extract all headers
        data["headers"] = {k: v for k, v in msg.items()}

        # Extract Received headers (hop chain)
        data["received_headers"] = msg.get_all("Received") or []

        # Extract authentication headers
        data["auth_results"] = msg.get("Authentication-Results", "")
        data["dkim_signature"] = msg.get("DKIM-Signature", "")
        data["spf_received"] = msg.get("Received-SPF", "")

        # Extract body
        data["body_text"] = ""
        data["body_html"] = ""

        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                disp = str(part.get("Content-Disposition", ""))

                if "attachment" not in disp:
                    if ct == "text/plain":
                        try:
                            data["body_text"] = part.get_content()
                        except Exception:
                            data["body_text"] = str(part.get_payload(decode=True) or b"", errors="ignore")
                    elif ct == "text/html":
                        try:
                            data["body_html"] = part.get_content()
                        except Exception:
                            data["body_html"] = str(part.get_payload(decode=True) or b"", errors="ignore")
        else:
            ct = msg.get_content_type()
            try:
                content = msg.get_content()
            except Exception:
                content = str(msg.get_payload(decode=True) or b"", errors="ignore")

            if ct == "text/plain":
                data["body_text"] = content
            elif ct == "text/html":
                data["body_html"] = content

        # Extract URLs from both text and HTML body
        data["urls"] = self._extract_urls(data["body_text"], data["body_html"])

        # Extract attachments
        data["attachments"] = self._extract_attachments(msg)

        return data

    def _extract_urls(self, text_body, html_body):
        """Extract all URLs from email body."""
        urls = set()

        # URLs from plain text
        url_pattern = re.compile(
            r'https?://[^\s<>"\')\]}>]+',
            re.IGNORECASE
        )

        if text_body:
            urls.update(url_pattern.findall(text_body))
        if html_body:
            urls.update(url_pattern.findall(html_body))

        # Also extract href values from HTML
        if html_body:
            href_pattern = re.compile(
                r'href=["\']?(https?://[^\s"\'<>]+)',
                re.IGNORECASE
            )
            urls.update(href_pattern.findall(html_body))

        return list(urls)

    def _extract_attachments(self, msg):
        """Extract attachment metadata from email."""
        attachments = []

        if not msg.is_multipart():
            return attachments

        for part in msg.walk():
            disp = str(part.get("Content-Disposition", ""))
            if "attachment" in disp or "inline" in disp:
                filename = part.get_filename() or "unnamed"
                ct = part.get_content_type()
                payload = part.get_payload(decode=True)
                size = len(payload) if payload else 0

                attachments.append({
                    "filename": filename,
                    "content_type": ct,
                    "size": size,
                    "extension": os.path.splitext(filename)[1].lower() if "." in filename else "",
                })

        return attachments


import os
