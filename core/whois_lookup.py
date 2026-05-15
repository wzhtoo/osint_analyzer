"""
whois_lookup.py
WHOIS passive lookup — python-whois library required.
"""

import datetime
from utils.deps import WHOIS_OK


def do_whois(domain: str) -> dict:
    """
    Return dict of WHOIS fields plus optional '_obj' key holding raw whois object.
    On error, returns {'error': '...'}.
    """
    if not WHOIS_OK:
        return {"error": "python-whois မတပ်ဆင်ရသေး — pip install python-whois"}

    try:
        import whois
        w = whois.whois(domain)
    except Exception as e:
        return {"error": f"WHOIS ရယူမရ: {e}"}

    def fmt(v):
        if isinstance(v, list):
            v = v[0]
        if isinstance(v, datetime.datetime):
            return v.strftime("%Y-%m-%d %H:%M UTC")
        return str(v) if v else "—"

    return {
        "_obj":           w,
        "Registrar":      fmt(getattr(w, "registrar", None)),
        "Creation date":  fmt(getattr(w, "creation_date", None)),
        "Expiry date":    fmt(getattr(w, "expiration_date", None)),
        "Updated date":   fmt(getattr(w, "updated_date", None)),
        "Name servers":   ", ".join(w.name_servers) if w.name_servers else "—",
        "Country":        fmt(getattr(w, "country", None)),
        "Registrant org": fmt(getattr(w, "org", None)),
        "Emails":         (
            ", ".join(w.emails)
            if isinstance(getattr(w, "emails", None), list)
            else fmt(getattr(w, "emails", None))
        ),
        "DNSSEC":         fmt(getattr(w, "dnssec", None)),
    }
