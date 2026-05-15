"""
http_check.py
Passive HTTP header check — HEAD request only, no page content fetched.
"""

from utils.deps import REQUESTS_OK

HEADERS = {"User-Agent": "Mozilla/5.0 (OSINT-Analyzer/1.0)"}


def do_http_headers(full_url: str) -> dict:
    """
    Send a HEAD request and return interesting response headers.
    On error returns {'error': '...'}.
    """
    if not REQUESTS_OK:
        return {"error": "requests မတပ်ဆင်ရသေး — pip install requests"}

    import requests

    try:
        r = requests.head(
            full_url,
            timeout=8,
            allow_redirects=True,
            headers=HEADERS,
        )
    except Exception as e:
        return {"error": f"HTTP header ရယူမရ: {e}"}

    redirect_chain = (
        " → ".join(str(resp.url) for resp in r.history)
        if r.history
        else "မရှိ"
    )

    return {
        "Status code":       str(r.status_code),
        "Final URL":         r.url,
        "Server":            r.headers.get("Server", "—"),
        "Content-Type":      r.headers.get("Content-Type", "—"),
        "X-Powered-By":      r.headers.get("X-Powered-By", "—"),
        "Strict-Transport":  r.headers.get("Strict-Transport-Security", "—"),
        "X-Frame-Options":   r.headers.get("X-Frame-Options", "—"),
        "Redirect chain":    redirect_chain,
    }
