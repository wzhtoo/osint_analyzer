"""
Passive OSINT Phishing Analyzer
================================
Educational use only — Home Lab / personal network အတွက်သာ။

Run:
    python main.py

Install:
    pip install python-whois dnspython requests
"""

from ui.app import App
from utils.deps import check_dependencies

if __name__ == "__main__":
    print("=" * 60)
    print("  Passive OSINT Phishing Analyzer")
    print("  Educational use only — Home Lab")
    print("=" * 60)
    check_dependencies()
    app = App()
    app.mainloop()
