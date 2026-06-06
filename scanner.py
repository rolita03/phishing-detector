# ─────────────────────────────────────────────────────────────────────────────
# scanner.py — Five independent checks
# Each returns: [{"check": "...", "reason": "...", "weight": N}, ...]
# Sources: Hoxhunt Phishing Trends 2024-2026, PhishTank patterns
# ─────────────────────────────────────────────────────────────────────────────

import re
from keywords import (
    PHISHING_KEYWORDS,
    TRUSTED_BRANDS,
    FREE_EMAIL_PROVIDERS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    URL_IP_WEIGHT,
    URL_HTTP_WEIGHT,
    URL_TYPO_WEIGHT,
    URL_SHORTENER_WEIGHT,
    URL_SUSPICIOUS_TLD,
    URL_REDIRECT_WEIGHT,
    SENDER_MISMATCH_WEIGHT,
    SENDER_FREE_EMAIL_WEIGHT,
    SENDER_SUSPICIOUS_TLD,
    HEADER_SPF_FAIL_WEIGHT,
    HEADER_DKIM_FAIL_WEIGHT,
    HEADER_NAME_MISMATCH_WEIGHT,
    HEADER_NO_MESSAGE_ID,
    ATTACHMENT_HTML_WEIGHT,
    ATTACHMENT_SVG_WEIGHT,
    ATTACHMENT_MACRO_WEIGHT,
    ATTACHMENT_DOUBLE_EXT,
    ATTACHMENT_SUSPICIOUS,
)


# ── CHECK 1: Keywords ─────────────────────────────────────────────────────────

def check_keywords(email_text: str) -> list[dict]:
    """
    Scans email body for known phishing phrases.
    Covers: urgency, credential harvesting, MFA bypass, HR/IT impersonation,
    invoice scams, recruitment scams, reward tactics.
    """
    flags = []
    text_lower = email_text.lower()

    for phrase, weight in PHISHING_KEYWORDS.items():
        if phrase in text_lower:
            flags.append({
                "check": "KEYWORD",
                "reason": f'Phishing phrase detected: "{phrase}"',
                "weight": weight,
            })

    return flags


# ── CHECK 2: URLs ─────────────────────────────────────────────────────────────

def check_urls(email_text: str) -> list[dict]:
    """
    Extracts all URLs and checks for:
    - Raw IP addresses (no domain name)
    - HTTP instead of HTTPS
    - Typosquatted domains (paypa1.com, g00gle.com)
    - URL shorteners hiding real destination
    - Suspicious TLDs (.ru, .xyz, .tk, .zip, etc.)
    - Redirect parameters (?url=, ?redirect=, ?next=)
    """
    flags = []

    url_pattern = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
    urls = url_pattern.findall(email_text)

    for url in urls:
        url_lower = url.lower()

        # ── IP-based URL ──────────────────────────────────────────────────────
        if re.match(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            flags.append({
                "check": "URL",
                "reason": f'IP-based URL (no domain name): {url}',
                "weight": URL_IP_WEIGHT,
            })

        # ── HTTP (not HTTPS) ──────────────────────────────────────────────────
        if url.startswith("http://"):
            flags.append({
                "check": "URL",
                "reason": f'Insecure HTTP link (not HTTPS): {url}',
                "weight": URL_HTTP_WEIGHT,
            })

        # ── Extract domain for further checks ─────────────────────────────────
        domain_match = re.search(r'https?://([^/\s?#]+)', url)
        if not domain_match:
            continue
        domain = domain_match.group(1).lower()

        # ── URL shortener ─────────────────────────────────────────────────────
        if any(shortener in domain for shortener in URL_SHORTENERS):
            flags.append({
                "check": "URL",
                "reason": f'URL shortener hides real destination: {domain}',
                "weight": URL_SHORTENER_WEIGHT,
            })

        # ── Suspicious TLD ────────────────────────────────────────────────────
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld) or f"{tld}/" in url_lower:
                flags.append({
                    "check": "URL",
                    "reason": f'Suspicious TLD "{tld}" in URL: {domain}',
                    "weight": URL_SUSPICIOUS_TLD,
                })
                break

        # ── Typosquatting ─────────────────────────────────────────────────────
        for brand in TRUSTED_BRANDS:
            if len(brand) >= 4 and brand[:4] in domain and brand not in domain:
                flags.append({
                    "check": "URL",
                    "reason": f'Possible typosquatted domain "{domain}" '
                              f'impersonating "{brand}"',
                    "weight": URL_TYPO_WEIGHT,
                })
                break

        # ── Redirect parameter ────────────────────────────────────────────────
        redirect_params = ["?url=", "?redirect=", "?next=", "?goto=", "?return="]
        if any(p in url_lower for p in redirect_params):
            flags.append({
                "check": "URL",
                "reason": f'URL contains redirect parameter (may hide real destination): {url}',
                "weight": URL_REDIRECT_WEIGHT,
            })

    return flags


# ── CHECK 3: Sender ───────────────────────────────────────────────────────────

def check_sender(email_text: str) -> list[dict]:
    """
    Checks From: header for:
    - Display name impersonating a trusted brand but wrong domain
    - Business email sent from free provider (Gmail, Yahoo, etc.)
    - Sender domain using suspicious TLD
    """
    flags = []

    from_pattern = re.compile(
        r'From:\s*(?:"?([^"<\n]+)"?\s*)?<?([a-zA-Z0-9._%+\-]+@([\w.\-]+))>?',
        re.IGNORECASE
    )
    match = from_pattern.search(email_text)

    if not match:
        return flags

    display_name  = (match.group(1) or "").strip().lower()
    full_email    = (match.group(2) or "").strip().lower()
    actual_domain = (match.group(3) or "").strip().lower()

    # ── Brand impersonation ───────────────────────────────────────────────────
    for brand in TRUSTED_BRANDS:
        if brand in display_name and brand not in actual_domain:
            flags.append({
                "check": "SENDER",
                "reason": (
                    f'Display name mentions "{brand}" '
                    f'but email comes from "{actual_domain}"'
                ),
                "weight": SENDER_MISMATCH_WEIGHT,
            })

    # ── Free email provider used for business ─────────────────────────────────
    if actual_domain in FREE_EMAIL_PROVIDERS:
        # Only flag if display name suggests a business/brand
        if any(brand in display_name for brand in TRUSTED_BRANDS) or \
           any(word in display_name for word in ["support", "service", "team",
                                                  "noreply", "admin", "security",
                                                  "billing", "hr", "payroll"]):
            flags.append({
                "check": "SENDER",
                "reason": (
                    f'Business-sounding sender "{display_name}" '
                    f'using free email provider "{actual_domain}"'
                ),
                "weight": SENDER_FREE_EMAIL_WEIGHT,
            })

    # ── Suspicious TLD in sender domain ──────────────────────────────────────
    for tld in SUSPICIOUS_TLDS:
        if actual_domain.endswith(tld):
            flags.append({
                "check": "SENDER",
                "reason": f'Sender domain "{actual_domain}" uses suspicious TLD "{tld}"',
                "weight": SENDER_SUSPICIOUS_TLD,
            })
            break

    return flags


# ── CHECK 4: Headers ──────────────────────────────────────────────────────────

def check_headers(email_text: str) -> list[dict]:
    """
    Checks raw email headers for:
    - SPF fail
    - DKIM fail
    - Reply-To domain different from From domain
    - Missing Message-ID (common in bulk phishing tools)
    """
    flags = []
    text_lower = email_text.lower()

    # ── SPF fail ──────────────────────────────────────────────────────────────
    if "spf=fail" in text_lower or "spf fail" in text_lower:
        flags.append({
            "check": "HEADER",
            "reason": "SPF check failed — sender domain could not be verified",
            "weight": HEADER_SPF_FAIL_WEIGHT,
        })

    # ── DKIM fail ─────────────────────────────────────────────────────────────
    if "dkim=fail" in text_lower or "dkim fail" in text_lower:
        flags.append({
            "check": "HEADER",
            "reason": "DKIM check failed — email signature is invalid",
            "weight": HEADER_DKIM_FAIL_WEIGHT,
        })

    # ── Reply-To mismatch ─────────────────────────────────────────────────────
    from_match  = re.search(r'From:.*?@([\w.\-]+)', email_text, re.IGNORECASE)
    reply_match = re.search(r'Reply-To:.*?@([\w.\-]+)', email_text, re.IGNORECASE)

    if from_match and reply_match:
        from_domain  = from_match.group(1).lower()
        reply_domain = reply_match.group(1).lower()
        if from_domain != reply_domain:
            flags.append({
                "check": "HEADER",
                "reason": (
                    f'Reply-To domain "{reply_domain}" differs from '
                    f'From domain "{from_domain}" — replies go to attacker'
                ),
                "weight": HEADER_NAME_MISMATCH_WEIGHT,
            })

    # ── Missing Message-ID ────────────────────────────────────────────────────
    if "message-id:" not in text_lower:
        flags.append({
            "check": "HEADER",
            "reason": "Missing Message-ID header — common in bulk phishing tools",
            "weight": HEADER_NO_MESSAGE_ID,
        })

    return flags


# ── CHECK 5: Attachments ──────────────────────────────────────────────────────

def check_attachments(email_text: str) -> list[dict]:
    """
    Scans for suspicious attachment references in the email body/headers.
    Based on Hoxhunt 2024 findings:
    - HTML attachments: credential harvesting pages
    - SVG attachments: 50x surge in 2024, used to embed malicious scripts
    - Office macros (.xlsm, .docm): malware delivery
    - Double extensions (invoice.pdf.exe): disguised executables
    - Suspicious types (.iso, .img, .lnk): malware containers
    """
    flags = []
    text_lower = email_text.lower()

    # ── HTML attachment ───────────────────────────────────────────────────────
    if re.search(r'\b\w+\.html?\b', text_lower):
        flags.append({
            "check": "ATTACHMENT",
            "reason": "HTML attachment detected — commonly used as fake login pages",
            "weight": ATTACHMENT_HTML_WEIGHT,
        })

    # ── SVG attachment (50x surge in 2024 per Hoxhunt) ───────────────────────
    if re.search(r'\b\w+\.svg\b', text_lower):
        flags.append({
            "check": "ATTACHMENT",
            "reason": "SVG attachment detected — surged 50x in 2024, used to embed malicious scripts",
            "weight": ATTACHMENT_SVG_WEIGHT,
        })

    # ── Office macro files ────────────────────────────────────────────────────
    macro_pattern = re.search(r'\b\w+\.(xlsm|docm|pptm|xlam|xltm)\b', text_lower)
    if macro_pattern:
        flags.append({
            "check": "ATTACHMENT",
            "reason": f'Macro-enabled Office file detected: "{macro_pattern.group()}" — '
                      f'commonly used to deliver malware',
            "weight": ATTACHMENT_MACRO_WEIGHT,
        })

    # ── Double extension (e.g. invoice.pdf.exe) ───────────────────────────────
    double_ext = re.search(
        r'\b\w+\.(pdf|doc|docx|xls|xlsx|txt|jpg|png)\.(exe|bat|cmd|vbs|js|ps1)\b',
        text_lower
    )
    if double_ext:
        flags.append({
            "check": "ATTACHMENT",
            "reason": f'Double extension file detected: "{double_ext.group()}" — '
                      f'disguised executable',
            "weight": ATTACHMENT_DOUBLE_EXT,
        })

    # ── Other suspicious attachment types ─────────────────────────────────────
    suspicious_exts = {
        ".iso": "disk image used to bypass email filters",
        ".img": "disk image used to bypass email filters",
        ".lnk": "Windows shortcut used to execute malware",
        ".exe": "executable file",
        ".bat": "batch script",
        ".vbs": "Visual Basic script",
        ".ps1": "PowerShell script",
    }
    for ext, reason in suspicious_exts.items():
        if re.search(rf'\b\w+\{ext}\b', text_lower):
            flags.append({
                "check": "ATTACHMENT",
                "reason": f'Suspicious attachment type "{ext}" — {reason}',
                "weight": ATTACHMENT_SUSPICIOUS,
            })

    return flags


# ── Run all checks ────────────────────────────────────────────────────────────

def run_all_checks(email_text: str) -> list[dict]:
    """
    Runs all 5 checks and returns combined list of all flags.
    """
    flags = []
    flags.extend(check_keywords(email_text))
    flags.extend(check_urls(email_text))
    flags.extend(check_sender(email_text))
    flags.extend(check_headers(email_text))
    flags.extend(check_attachments(email_text))
    return flags
