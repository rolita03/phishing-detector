# ─────────────────────────────────────────────────────────────────────────────
# keywords.py — All weights and thresholds
# Tune here without touching any other file
# Sources: Hoxhunt Phishing Trends Report 2024-2026, PhishTank patterns
# ─────────────────────────────────────────────────────────────────────────────

PHISHING_KEYWORDS = {

    # ── Urgency & Fear (classic, still #1 tactic) ────────────────────────────
    "urgent action required": 10,
    "immediate action": 10,
    "act now": 8,
    "respond immediately": 8,
    "within 24 hours": 7,
    "within 48 hours": 6,
    "your account will be suspended": 10,
    "your account has been compromised": 10,
    "your account will be closed": 10,
    "your account has been locked": 9,
    "your access has been restricted": 9,
    "failure to respond": 8,
    "do not ignore this email": 7,
    "last warning": 9,
    "final notice": 8,
    "immediate response required": 9,

    # ── Credential Harvesting ─────────────────────────────────────────────────
    "verify your account": 10,
    "confirm your identity": 9,
    "update your information": 8,
    "validate your account": 9,
    "click here to verify": 10,
    "enter your password": 10,
    "provide your details": 8,
    "re-enter your credentials": 10,
    "confirm your password": 10,
    "update your payment details": 9,
    "verify your email address": 8,
    "confirm your billing information": 9,

    # ── MFA / 2FA Bypass (growing trend per Hoxhunt 2024-2026) ───────────────
    "enter your verification code": 9,
    "enter your one-time password": 9,
    "enter your otp": 9,
    "your authentication code": 8,
    "two-factor authentication required": 7,
    "verify your identity with code": 9,
    "session expired": 7,
    "re-authenticate": 8,
    "your session has expired": 8,

    # ── HR / IT Internal Impersonation (7.4% failure rate — highest of all) ──
    "it department": 7,
    "hr department": 7,
    "human resources": 6,
    "it helpdesk": 8,
    "system administrator": 7,
    "password reset required": 9,
    "mandatory password update": 9,
    "company policy update": 7,
    "employee benefits update": 7,
    "payroll update": 8,
    "direct deposit update": 9,
    "w-2 available": 7,
    "your vpn access": 7,
    "remote access": 6,
    "it security alert": 8,
    "security policy violation": 8,

    # ── Invoice / Payment Scams (top business email compromise pattern) ───────
    "invoice attached": 8,
    "payment overdue": 9,
    "outstanding invoice": 8,
    "payment required": 8,
    "wire transfer": 9,
    "bank transfer details": 9,
    "update banking information": 10,
    "change payment method": 9,
    "new bank account details": 10,
    "remittance advice": 7,
    "purchase order": 6,
    "urgent payment": 9,

    # ── Recruitment Scams (sharp growth per Hoxhunt 2024) ────────────────────
    "job offer": 6,
    "we found your resume": 7,
    "exciting opportunity": 6,
    "work from home": 6,
    "remote position available": 6,
    "salary up to": 6,
    "immediate hire": 7,
    "no experience required": 7,
    "apply now": 5,

    # ── Reward / Prize Tactics ────────────────────────────────────────────────
    "you have been selected": 7,
    "congratulations you won": 8,
    "claim your prize": 8,
    "free gift": 6,
    "you are a winner": 7,
    "limited time offer": 6,
    "exclusive offer": 5,
    "you have been chosen": 7,

    # ── Account Risk ──────────────────────────────────────────────────────────
    "your account is at risk": 9,
    "suspicious activity detected": 9,
    "unauthorized access": 9,
    "unusual sign-in activity": 9,
    "login attempt from new device": 8,
    "we noticed a sign-in": 7,
    "security breach": 9,
    "data breach": 8,

    # ── Generic Phishing Phrases ──────────────────────────────────────────────
    "click the link below": 7,
    "click immediately": 9,
    "dear customer": 5,
    "dear user": 5,
    "dear account holder": 6,
    "dear valued customer": 6,
    "kindly click": 7,
    "please click here": 6,
    "follow the link": 6,
    "open the attachment": 8,
    "see attached document": 7,
    "review the attached": 7,
}

# ── Risk Score Thresholds ─────────────────────────────────────────────────────
THRESHOLD_LOW    = 15   # 0–15   = LOW
THRESHOLD_MEDIUM = 35   # 16–35  = MEDIUM
                        # 36+    = HIGH

# ── Individual Check Weights ──────────────────────────────────────────────────

# URL checks
URL_IP_WEIGHT         = 12   # Raw IP address in URL
URL_HTTP_WEIGHT       = 8    # HTTP instead of HTTPS
URL_TYPO_WEIGHT       = 10   # Typosquatted domain
URL_SHORTENER_WEIGHT  = 8    # URL shortener hiding real destination
URL_SUSPICIOUS_TLD    = 9    # Suspicious TLD (.ru, .xyz, .tk, etc.)
URL_REDIRECT_WEIGHT   = 7    # URL contains redirect parameter

# Sender checks
SENDER_MISMATCH_WEIGHT      = 12  # Display name vs domain mismatch
SENDER_FREE_EMAIL_WEIGHT    = 6   # Business email from Gmail/Yahoo/Hotmail
SENDER_SUSPICIOUS_TLD       = 8   # Sender domain has suspicious TLD

# Header checks
HEADER_SPF_FAIL_WEIGHT      = 10  # SPF authentication failed
HEADER_DKIM_FAIL_WEIGHT     = 10  # DKIM signature failed
HEADER_NAME_MISMATCH_WEIGHT = 8   # Reply-To differs from From
HEADER_NO_MESSAGE_ID        = 5   # Missing Message-ID (common in spam)

# Attachment checks
ATTACHMENT_HTML_WEIGHT      = 9   # HTML attachment (credential harvesting page)
ATTACHMENT_SVG_WEIGHT       = 10  # SVG attachment (50x surge in 2024 per Hoxhunt)
ATTACHMENT_MACRO_WEIGHT     = 10  # Office file with macro (.xlsm, .docm)
ATTACHMENT_DOUBLE_EXT       = 10  # Double extension (invoice.pdf.exe)
ATTACHMENT_SUSPICIOUS       = 7   # Other suspicious types (.iso, .img, .lnk)

# Suspicious TLDs — commonly used in phishing (not legitimate business domains)
SUSPICIOUS_TLDS = [
    ".ru", ".lv", ".tk", ".xyz", ".top", ".club", ".work",
    ".click", ".link", ".gq", ".ml", ".cf", ".ga", ".pw",
    ".zip", ".mov",  # new gTLDs abused for phishing
]

# URL shortener domains — hide real destination
URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "short.link", "rebrand.ly", "cutt.ly", "is.gd", "buff.ly",
]

# Trusted brands commonly impersonated
TRUSTED_BRANDS = [
    "paypal", "google", "amazon", "apple", "microsoft", "outlook",
    "netflix", "facebook", "instagram", "twitter", "linkedin",
    "dropbox", "docusign", "zoom", "teams", "sharepoint", "onedrive",
    "bank", "chase", "wellsfargo", "citibank", "hsbc", "barclays",
    "dhl", "fedex", "ups", "usps",  # delivery scams
    "irs", "hmrc", "gov",           # government impersonation
]

# Free email providers — suspicious when used for business communication
FREE_EMAIL_PROVIDERS = [
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "aol.com", "protonmail.com", "mail.com", "yandex.com",
]
