"""
constants.py
Color scheme, suspicious TLD list, phishing keywords
"""

# ── Color scheme ───────────────────────────────────────────────────────────────
BG      = "#0f1117"
SURFACE = "#1a1d27"
CARD    = "#20232f"
BORDER  = "#2e3148"
ACCENT  = "#4f8ef7"
DANGER  = "#e05252"
WARN    = "#e8a03b"
OK      = "#4caf7d"
MUTED   = "#7b80a0"
FG      = "#e2e4f0"
FG2     = "#a0a4be"
MONO    = "Consolas"

# ── Suspicious TLDs ────────────────────────────────────────────────────────────
SUSPICIOUS_TLDS = {
    "vip", "xyz", "top", "click", "icu", "gq", "cf", "tk", "ml", "ga",
    "buzz", "cam", "beauty", "hair", "loan", "work", "date", "racing",
    "win", "download", "stream", "review", "party", "trade", "science",
}

# ── Phishing keywords ──────────────────────────────────────────────────────────
PHISHING_KEYWORDS = [
    "login", "signin", "account", "verify", "secure", "update", "confirm",
    "banking", "paypal", "password", "credential", "wallet", "support",
    "recover", "suspended", "unusual", "activity",
]
