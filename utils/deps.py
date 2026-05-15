"""
deps.py
Library availability check and import flags
"""


def check_dependencies():
    missing = []
    if not WHOIS_OK:
        missing.append("python-whois")
    if not DNS_OK:
        missing.append("dnspython")
    if not REQUESTS_OK:
        missing.append("requests")

    if missing:
        print(f"\n  ⚠  Install လုပ်ရန် လိုသေးသည်:")
        print(f"     pip install {' '.join(missing)}\n")
        print("  WHOIS/DNS/HTTP features အချို့ မပြနိုင်သော်လည်း app ဖွင့်သည်\n")
    else:
        print("\n  ✓  Libraries အားလုံး ရှိသည်\n")


try:
    import whois  # noqa: F401
    WHOIS_OK = True
except ImportError:
    WHOIS_OK = False

try:
    import dns.resolver  # noqa: F401
    DNS_OK = True
except ImportError:
    DNS_OK = False

try:
    import requests  # noqa: F401
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False
