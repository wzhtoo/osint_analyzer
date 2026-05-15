"""
url_utils.py
URL parsing helpers and external OSINT link builder
"""

import base64
import urllib.parse


def extract_domain(raw: str) -> tuple[str, str]:
    """Return (hostname, full_url) from any raw URL or domain string."""
    raw = raw.strip()
    if not raw.startswith("http"):
        raw = "https://" + raw
    p = urllib.parse.urlparse(raw)
    return p.netloc or raw, raw


def build_external_links(domain: str, full_url: str) -> list[tuple[str, str]]:
    """Return list of (label, url) for passive OSINT tools."""
    enc_url    = urllib.parse.quote(full_url, safe="")
    enc_domain = urllib.parse.quote(domain, safe="")
    b64        = base64.urlsafe_b64encode(full_url.encode()).decode().rstrip("=")

    return [
        ("VirusTotal — URL",    f"https://www.virustotal.com/gui/url/{b64}"),
        ("VirusTotal — Domain", f"https://www.virustotal.com/gui/domain/{domain}"),
        ("URLScan.io",          f"https://urlscan.io/search/#page.domain:{enc_domain}"),
        ("AbuseIPDB",           f"https://www.abuseipdb.com/check/{enc_domain}"),
        ("WHOIS (whois.com)",   f"https://www.whois.com/whois/{domain}"),
        ("DNS Checker",         f"https://dnschecker.org/#A/{enc_domain}"),
        ("MXToolbox",           f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{enc_domain}"),
        ("Wayback Machine",     f"https://web.archive.org/web/*/{domain}"),
        ("PhishTank",           f"https://phishtank.org/phish_search.php?term={enc_domain}&valid=y&active=y&Search=Search"),
        ("Shodan",              f"https://www.shodan.io/search?query={enc_domain}"),
    ]
