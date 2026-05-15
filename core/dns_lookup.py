"""
dns_lookup.py
Passive DNS record lookup — socket + optional dnspython.
"""

import socket
from utils.deps import DNS_OK


def do_dns(domain: str) -> dict:
    """
    Return dict of DNS record types → values.
    A record via socket is always attempted.
    MX/NS/TXT/CNAME require dnspython.
    """
    result: dict[str, str] = {}

    # A record via socket (no extra library needed)
    try:
        ip = socket.gethostbyname(domain)
        result["A (socket)"] = ip
    except Exception as e:
        result["A (socket)"] = f"မရ — {e}"

    if not DNS_OK:
        result["note"] = "dnspython မတပ်ဆင်ရသေး — pip install dnspython (MX/TXT/NS ရရန်)"
        return result

    import dns.resolver

    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answers     = dns.resolver.resolve(domain, rtype, lifetime=5)
            result[rtype] = "\n".join(r.to_text() for r in answers)
        except Exception:
            result[rtype] = "—"

    return result
