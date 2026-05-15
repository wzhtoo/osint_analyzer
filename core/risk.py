"""
risk.py
Heuristic risk scoring — passive analysis only, no active probing.
"""

import re
import datetime
from utils.constants import SUSPICIOUS_TLDS, PHISHING_KEYWORDS


def risk_score(
    domain: str,
    full_url: str,
    whois_obj=None,
) -> tuple[int, list[str]]:
    """
    Return (score, notes).
    Higher score = more suspicious.
    Max practical score ≈ 12.
    """
    score = 0
    notes: list[str] = []

    tld = domain.split(".")[-1].lower()

    # ── TLD check ──────────────────────────────────────────────────────────────
    if tld in SUSPICIOUS_TLDS:
        score += 3
        notes.append(f"⚠  .{tld} သည် scammer များနှစ်သက်သော TLD ဖြစ်သည်")

    # ── IP as host ─────────────────────────────────────────────────────────────
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 4
        notes.append("⚠  IP address ဖြင့် host လုပ်ထားသည် — domain မဟုတ်")

    # ── URL length ─────────────────────────────────────────────────────────────
    if len(full_url) > 75:
        score += 1
        notes.append(f"ℹ  URL အရှည် {len(full_url)} chars — ပုံမှန်ထက် ရှည်သည်")

    # ── Phishing keywords ──────────────────────────────────────────────────────
    kw_found = [k for k in PHISHING_KEYWORDS if k in full_url.lower()]
    if kw_found:
        score += len(kw_found)
        notes.append(f"⚠  Phishing keyword တွေ့ရသည် → {', '.join(kw_found)}")

    # ── Excessive subdomains ───────────────────────────────────────────────────
    sub_count = len(domain.split(".")) - 2
    if sub_count >= 2:
        score += 2
        notes.append(f"⚠  Subdomain အများကြီး ပါနေသည် ({sub_count} ခု) — cloaking ဖြစ်နိုင်")

    # ── Path depth ─────────────────────────────────────────────────────────────
    import urllib.parse
    try:
        parts      = urllib.parse.urlparse(full_url if full_url.startswith("http") else "https://" + full_url)
        path_depth = len([p for p in parts.path.split("/") if p])
        if path_depth > 3:
            score += 1
            notes.append(f"ℹ  Path depth = {path_depth}")
    except Exception:
        pass

    # ── WHOIS age ──────────────────────────────────────────────────────────────
    if whois_obj:
        try:
            cd = whois_obj.creation_date
            if isinstance(cd, list):
                cd = cd[0]
            if cd and isinstance(cd, datetime.datetime):
                age_days = (datetime.datetime.now() - cd).days
                if age_days < 90:
                    score += 3
                    notes.append(f"⚠  Domain မကြာသေးမီ {age_days} ရက်က register လုပ်ထားသည်")
                elif age_days < 365:
                    score += 1
                    notes.append(f"ℹ  Domain အသက် {age_days} ရက် (၁ နှစ်အောက်)")
        except Exception:
            pass

    if score == 0:
        notes.append("✓  ထင်ရှားသော risk indicator မတွေ့ရ (passive check သာဖြစ်သည်)")

    return score, notes
