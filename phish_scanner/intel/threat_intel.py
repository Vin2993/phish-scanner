"""
Threat Intelligence Module
Contains known-bad indicators for offline enrichment.
In a production tool, this would query external APIs like
VirusTotal, AbuseIPDB, or URLhaus.
"""


KNOWN_PHISHING_DOMAINS = {
    "secure-login-microsoft.com",
    "paypal-verify-account.xyz",
    "apple-id-confirm.top",
    "google-security-alert.club",
    "amazon-delivery-update.buzz",
    "netflix-payment-update.info",
    "login-banking-secure.com",
    "account-verify-now.xyz",
    "dropbox-shared-file.link",
}

KNOWN_MALICIOUS_IPS = {
    "45.33.32.156",
    "203.0.113.42",
    "198.51.100.77",
    "192.0.2.100",
}

DISPOSABLE_EMAIL_DOMAINS = {
    "tempmail.com", "throwaway.email", "guerrillamail.com",
    "mailinator.com", "10minutemail.com", "trashmail.com",
    "fakeinbox.com", "sharklasers.com", "guerrillamailblock.com",
    "yopmail.com", "dispostable.com", "maildrop.cc",
}


def is_known_phishing_domain(domain):
    """Check if domain is in the known phishing list."""
    return domain.lower() in KNOWN_PHISHING_DOMAINS


def is_disposable_email(domain):
    """Check if domain is a disposable email provider."""
    return domain.lower() in DISPOSABLE_EMAIL_DOMAINS


def is_known_malicious_ip(ip):
    """Check if IP is in the known malicious list."""
    return ip in KNOWN_MALICIOUS_IPS
