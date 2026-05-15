# OSINT Analyzer 

A modular Python-based tool for analyzing domain risks using OSINT (Open Source Intelligence) techniques. This tool provides WHOIS lookups, DNS records analysis, and HTTP header checks through a clean Tkinter-based User Interface.

## Features

- **WHOIS Lookup:** Fetch domain registration details.
- **DNS Records:** Retrieve and analyze DNS information.
- **HTTP Security Check:** Inspect HTTP headers (HEAD requests only for speed).
- **Risk Scoring Engine:** Heuristic-based engine to determine domain risk levels.
- **Clean UI:** Built with Tkinter for ease of use.

## Project Structure

Project ကို Modular ဖြစ်အောင် အောက်ပါအတိုင်း ဖွဲ့စည်းထားပါသည် -

```text
osint_analyzer/
│
├── main.py                  # Entry point of the application
│
├── core/
│   ├── risk.py              # Heuristic scoring engine
│   ├── whois_lookup.py      # WHOIS data fetcher
│   ├── dns_lookup.py        # DNS records analyzer
│   └── http_check.py        # HTTP headers checker
│
├── ui/
│   ├── app.py               # Main Tkinter window logic
│   └── widgets.py           # Reusable UI component helpers
│
└── utils/
    ├── constants.py         # Colors, TLD lists, and keywords
    ├── deps.py              # Library availability & dependency checks
    └── url_utils.py         # URL parser and link formatters
```

## Installation & Setup

1. **Clone the repository:**
```bash
git clone git@github.com-wzhtoo:wzhtoo/osint_analyzer.git
cd osint_analyzer
```


2. **Install dependencies:**
လိုအပ်သော Library များကို အောက်ပါ command ဖြင့် install လုပ်ပါ -
```bash
pip install python-whois dnspython requests
```


3. **Run the application:**
```bash
python main.py
```
## Usage

1. Application ကို ဖွင့်ပါ။
2. Analyze လုပ်လိုသော Domain သို့မဟုတ် URL ကို ရိုက်ထည့်ပါ။
3. "Analyze" button ကိုနှိပ်၍ Risk score နှင့် အသေးစိတ် အချက်အလက်များကို ကြည့်ရှုနိုင်ပါသည်။

## Contributing

ဒီ project ထဲမှာ feature အသစ်တွေ ထပ်ထည့်ချင်ရင်ဖြစ်ဖြစ်၊ bug တွေ ပြင်ချင်ရင်ဖြစ်ဖြစ် Pull Request (PR) တင်နိုင်ပါတယ်ဗျ။

## License

This project is licensed under the MIT License.

```bash
git add README.md
git commit -m "docs: add project structure and installation guide to README"
git push
```