"""
Analyzer: URL / Link Analysis
Checks URLs found in the email body for phishing indicators including
suspicious TLDs, URL shorteners, IP-based URLs, lookalike domains,
and mismatched display text.
"""

import re
from urllib.parse import urlparse
from phish_scanner.analyzers.base import BaseAnalyzer


SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".work", ".buzz", ".rest",
    ".gq", ".ml", ".cf", ".tk", ".ga",
    ".zip", ".mov", ".py",
    ".info", ".biz", ".click", ".link", ".win",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "tiny.cc", "shorturl.at",
    "cutt.ly", "rb.gy",
}

TRUSTED_BRANDS = {
    "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com", "azure.com"],
    "google": ["google.com", "gmail.com", "googleapis.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "aws.amazon.com"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com"],
    "linkedin": ["linkedin.com"],
    "dropbox": ["dropbox.com"],
}


class URLAnalyzer(BaseAnalyzer):
    name = "URL Analysis"
    description = "Checks URLs for phishing indicators"

    def analyze(self, email_data):
        findings = []
        urls = email_data.get("urls", [])

        if not urls:
            return findings

        seen_indicators = set()

        for url in urls:
            try:
                parsed = urlparse(url)
                domain = parsed.netloc.lower()
                path = parsed.path.lower()

                # Strip port number for domain checks
                if ":" in domain:
                    domain = domain.split(":")[0]

            except Exception:
                continue

            # Check 1: IP address instead of domain
            ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
            if ip_pattern.match(domain) and "ip_url" not in seen_indicators:
                findings.append({
                    "analyzer": self.name,
                    "severity": "high",
                    "indicator": "IP-Based URL",
                    "description": (
                        f"URL uses an IP address ({domain}) instead of a domain name. "
                        f"Legitimate services use domain names. IP-based URLs are "
                        f"commonly used in phishing to avoid domain reputation checks."
                    ),
                    "evidence": url,
                    "score": 20,
                })
                seen_indicators.add("ip_url")

            # Check 2: Suspicious TLD
            for tld in SUSPICIOUS_TLDS:
                if domain.endswith(tld) and f"tld_{tld}" not in seen_indicators:
                    findings.append({
                        "analyzer": self.name,
                        "severity": "medium",
                        "indicator": f"Suspicious TLD ({tld})",
                        "description": (
                            f"URL uses the '{tld}' top-level domain, which is commonly "
                            f"abused in phishing campaigns due to low registration costs "
                            f"and minimal verification requirements."
                        ),
                        "evidence": url,
                        "score": 10,
                    })
                    seen_indicators.add(f"tld_{tld}")
                    break

            # Check 3: URL shortener
            for shortener in URL_SHORTENERS:
                if domain == shortener and "shortener" not in seen_indicators:
                    findings.append({
                        "analyzer": self.name,
                        "severity": "medium",
                        "indicator": "URL Shortener",
                        "description": (
                            f"Email contains a shortened URL ({shortener}). URL shorteners "
                            f"hide the true destination and are frequently used in phishing "
                            f"to obscure malicious links."
                        ),
                        "evidence": url,
                        "score": 15,
                    })
                    seen_indicators.add("shortener")
                    break

            # Check 4: Lookalike / typosquat domains
            for brand, legit_domains in TRUSTED_BRANDS.items():
                if brand in domain and domain not in legit_domains:
                    # Check it's not a subdomain of a legit domain
                    is_legit_sub = any(domain.endswith("." + ld) for ld in legit_domains)
                    if not is_legit_sub and f"lookalike_{brand}" not in seen_indicators:
                        findings.append({
                            "analyzer": self.name,
                            "severity": "high",
                            "indicator": f"Lookalike Domain ({brand})",
                            "description": (
                                f"URL contains '{brand}' in the domain '{domain}' but "
                                f"is not an official {brand} domain. This is a common "
                                f"technique to create convincing phishing pages."
                            ),
                            "evidence": url,
                            "score": 25,
                        })
                        seen_indicators.add(f"lookalike_{brand}")

            # Check 5: Suspicious path keywords
            phish_path_keywords = [
                "login", "signin", "verify", "secure", "account",
                "update", "confirm", "banking", "password", "credential",
                "authenticate", "wallet", "suspend",
            ]
            for keyword in phish_path_keywords:
                if keyword in path and f"path_{keyword}" not in seen_indicators:
                    findings.append({
                        "analyzer": self.name,
                        "severity": "medium",
                        "indicator": f"Suspicious URL Path",
                        "description": (
                            f"URL path contains '{keyword}', which is commonly found "
                            f"in phishing URLs designed to mimic login or verification pages."
                        ),
                        "evidence": url,
                        "score": 10,
                    })
                    seen_indicators.add(f"path_{keyword}")
                    break

            # Check 6: Excessive subdomains
            subdomain_count = domain.count(".")
            if subdomain_count >= 3 and "excessive_subdomains" not in seen_indicators:
                findings.append({
                    "analyzer": self.name,
                    "severity": "medium",
                    "indicator": "Excessive Subdomains",
                    "description": (
                        f"URL has {subdomain_count} levels of subdomains ({domain}). "
                        f"Attackers use many subdomains to push the real domain out of "
                        f"view in the browser's address bar."
                    ),
                    "evidence": url,
                    "score": 10,
                })
                seen_indicators.add("excessive_subdomains")

            # Check 7: @ symbol in URL (credential-based redirect)
            if "@" in url and "at_in_url" not in seen_indicators:
                findings.append({
                    "analyzer": self.name,
                    "severity": "high",
                    "indicator": "@ Symbol in URL",
                    "description": (
                        "URL contains an '@' symbol, which can be used to redirect "
                        "the browser to a different domain than displayed. Everything "
                        "before the @ is treated as credentials, not as the hostname."
                    ),
                    "evidence": url,
                    "score": 20,
                })
                seen_indicators.add("at_in_url")

        # Overall URL count
        if len(urls) == 1:
            # Single link emails are common in phishing
            findings.append({
                "analyzer": self.name,
                "severity": "low",
                "indicator": "Single Link Email",
                "description": (
                    "Email contains exactly one URL. Phishing emails often contain "
                    "a single call-to-action link to a credential harvesting page."
                ),
                "evidence": urls[0],
                "score": 5,
            })

        return findings
