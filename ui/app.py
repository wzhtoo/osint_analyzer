"""
app.py
Main Tkinter application window — layout, tabs, and orchestration.
"""

import threading
import tkinter as tk
import webbrowser
from tkinter import ttk

from core.dns_lookup   import do_dns
from core.http_check   import do_http_headers
from core.risk         import risk_score
from core.whois_lookup import do_whois
from ui.widgets        import clear_widget, make_text_widget, write_row, write_section
from utils.constants   import (
    ACCENT, BG, BORDER, CARD, DANGER, FG, FG2,
    MONO, MUTED, OK, SURFACE, SUSPICIOUS_TLDS, WARN,
)
from utils.url_utils   import build_external_links, extract_domain


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Passive OSINT Phishing Analyzer")
        self.geometry("950x780")
        self.configure(bg=BG)
        self.resizable(True, True)
        self._build_ui()

    # ── UI layout ──────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_topbar()
        self._build_input_row()
        self._build_statusbar()
        self._build_progress()
        self._build_notebook()

    def _build_topbar(self):
        top = tk.Frame(self, bg=SURFACE, pady=12, padx=18)
        top.pack(fill="x")
        tk.Label(
            top, text="🔍  Passive OSINT Analyzer",
            bg=SURFACE, fg=FG, font=(MONO, 14, "bold"),
        ).pack(side="left")
        tk.Label(
            top, text="Educational use only — Home Lab",
            bg=SURFACE, fg=MUTED, font=("Segoe UI", 9),
        ).pack(side="right", pady=4)

    def _build_input_row(self):
        frame = tk.Frame(self, bg=BG, pady=14, padx=18)
        frame.pack(fill="x")
        tk.Label(frame, text="URL / Domain", bg=BG, fg=FG2,
                 font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 4))

        row = tk.Frame(frame, bg=BG)
        row.pack(fill="x")

        self.url_var = tk.StringVar(value="https://dljie.vip/3xqk")
        self.url_entry = tk.Entry(
            row, textvariable=self.url_var,
            bg=CARD, fg=FG, insertbackground=FG,
            relief="flat", font=(MONO, 11),
            highlightbackground=BORDER, highlightthickness=1,
        )
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=7, padx=(0, 10))
        self.url_entry.bind("<Return>", lambda _: self._run())

        self.btn = tk.Button(
            row, text="စစ်ဆေးရန်", command=self._run,
            bg=ACCENT, fg="white", relief="flat",
            font=("Segoe UI", 10, "bold"), padx=18, pady=6, cursor="hand2",
            activebackground="#3a7ae8", activeforeground="white",
        )
        self.btn.pack(side="left")

        tk.Button(
            row, text="Clear", command=self._clear,
            bg=CARD, fg=FG2, relief="flat",
            font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2",
        ).pack(side="left", padx=(6, 0))

    def _build_statusbar(self):
        self.status_var = tk.StringVar(value="URL ထည့်ပြီး စစ်ဆေးရန် button နှိပ်ပါ")
        tk.Label(
            self, textvariable=self.status_var,
            bg=BG, fg=MUTED, font=("Segoe UI", 9),
        ).pack(anchor="w", padx=18)

    def _build_progress(self):
        style = ttk.Style(self)
        style.theme_use("default")
        style.configure("TProgressbar", troughcolor=CARD, background=ACCENT)
        self.progress = ttk.Progressbar(self, mode="indeterminate")

    def _build_notebook(self):
        frame = tk.Frame(self, bg=BG, padx=18, pady=4)
        frame.pack(fill="both", expand=True)

        style = ttk.Style(self)
        style.configure("TNotebook",      background=BG, borderwidth=0)
        style.configure("TNotebook.Tab",  background=CARD, foreground=FG2,
                        padding=[14, 6],  font=("Segoe UI", 9))
        style.map("TNotebook.Tab",
                  background=[("selected", SURFACE)],
                  foreground=[("selected", FG)])

        self.nb = ttk.Notebook(frame)
        self.nb.pack(fill="both", expand=True)

        self.tab_risk    = self._make_tab("Risk Score")
        self.tab_whois   = self._make_tab("WHOIS")
        self.tab_dns     = self._make_tab("DNS")
        self.tab_headers = self._make_tab("HTTP Headers")
        self.tab_links   = self._make_tab("External Tools")

        self._init_risk_tab()
        self._init_links_tab()

    def _make_tab(self, label: str) -> tk.Frame:
        frame = tk.Frame(self.nb, bg=SURFACE)
        self.nb.add(frame, text=f"  {label}  ")
        return frame

    # ── Risk tab ───────────────────────────────────────────────────────────────
    def _init_risk_tab(self):
        top = tk.Frame(self.tab_risk, bg=SURFACE)
        top.pack(fill="x", padx=14, pady=(14, 4))

        self.score_canvas = tk.Canvas(top, width=90, height=90,
                                      bg=SURFACE, highlightthickness=0)
        self.score_canvas.pack(side="left", padx=(0, 18))

        right = tk.Frame(top, bg=SURFACE)
        right.pack(side="left", fill="both", expand=True)

        self.risk_label_var  = tk.StringVar(value="—")
        self.risk_domain_var = tk.StringVar(value="")
        tk.Label(right, textvariable=self.risk_label_var,
                 bg=SURFACE, fg=FG, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(right, textvariable=self.risk_domain_var,
                 bg=SURFACE, fg=MUTED, font=(MONO, 9)).pack(anchor="w")

        self.risk_text = make_text_widget(self.tab_risk)

    def _draw_score_ring(self, score: int):
        c = self.score_canvas
        c.delete("all")
        ratio = min(score / 12, 1.0)
        color = DANGER if ratio >= 0.5 else (WARN if ratio >= 0.25 else OK)
        c.create_oval(8, 8, 82, 82, outline=BORDER, width=8)
        c.create_arc(8, 8, 82, 82, start=90, extent=-(ratio * 360),
                     outline=color, width=8, style="arc")
        c.create_text(45, 45, text=str(score), fill=color, font=(MONO, 22, "bold"))

    # ── Links tab ──────────────────────────────────────────────────────────────
    def _init_links_tab(self):
        self.links_inner = tk.Frame(self.tab_links, bg=SURFACE)
        self.links_inner.pack(fill="both", expand=True, padx=14, pady=10)
        tk.Label(self.links_inner,
                 text="URL တစ်ခု စစ်ဆေးပြီးနောက် links ပေါ်လာပါမည်",
                 bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w")

    def _rebuild_links(self, links: list[tuple[str, str]]):
        for w in self.links_inner.winfo_children():
            w.destroy()
        tk.Label(self.links_inner,
                 text="Browser မှ ဖွင့်ရန် button နှိပ်ပါ — passive only",
                 bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 10))
        for name, url in links:
            row = tk.Frame(self.links_inner, bg=CARD,
                           highlightbackground=BORDER, highlightthickness=1)
            row.pack(fill="x", pady=3, ipady=4, ipadx=8)
            tk.Label(row, text=name, bg=CARD, fg=FG,
                     font=("Segoe UI", 10), width=22, anchor="w").pack(side="left", padx=8)
            tk.Label(row, text=url[:72] + ("…" if len(url) > 72 else ""),
                     bg=CARD, fg=MUTED, font=(MONO, 8)).pack(side="left", fill="x", expand=True)
            tk.Button(row, text="↗ ဖွင့်", command=lambda u=url: webbrowser.open(u),
                      bg=ACCENT, fg="white", relief="flat",
                      font=("Segoe UI", 8), padx=8, pady=2,
                      cursor="hand2").pack(side="right", padx=8)

    # ── Lazy tab text widgets ──────────────────────────────────────────────────
    @property
    def whois_widget(self):
        if not hasattr(self, "_w_whois"):
            self._w_whois = make_text_widget(self.tab_whois)
        return self._w_whois

    @property
    def dns_widget(self):
        if not hasattr(self, "_w_dns"):
            self._w_dns = make_text_widget(self.tab_dns)
        return self._w_dns

    @property
    def hdr_widget(self):
        if not hasattr(self, "_w_hdr"):
            self._w_hdr = make_text_widget(self.tab_headers)
        return self._w_hdr

    # ── Analysis orchestration ─────────────────────────────────────────────────
    def _run(self):
        url_raw = self.url_var.get().strip()
        if not url_raw:
            self.status_var.set("URL ထည့်ပါ")
            return
        self.btn.config(state="disabled", text="စစ်ဆေးနေသည်...")
        self.status_var.set(f"စစ်ဆေးနေသည် → {url_raw}")
        self.progress.pack(fill="x", padx=18, pady=2)
        self.progress.start(12)
        threading.Thread(target=self._analyze, args=(url_raw,), daemon=True).start()

    def _analyze(self, url_raw: str):
        domain, full_url = extract_domain(url_raw)
        whois_data  = do_whois(domain)
        whois_obj   = whois_data.pop("_obj", None)
        dns_data    = do_dns(domain)
        header_data = do_http_headers(full_url)
        score, notes = risk_score(domain, full_url, whois_obj)
        links       = build_external_links(domain, full_url)
        self.after(0, lambda: self._update_ui(
            domain, full_url, score, notes,
            whois_data, dns_data, header_data, links,
        ))

    def _update_ui(self, domain, full_url, score, notes,
                   whois_data, dns_data, header_data, links):
        self.progress.stop()
        self.progress.pack_forget()
        self.btn.config(state="normal", text="စစ်ဆေးရန်")
        self.status_var.set(f"ပြီးပါပြီ — {domain}")

        self._update_risk_tab(domain, full_url, score, notes)
        self._update_whois_tab(whois_data)
        self._update_dns_tab(dns_data)
        self._update_headers_tab(header_data)
        self._rebuild_links(links)

    # ── Tab updaters ───────────────────────────────────────────────────────────
    def _update_risk_tab(self, domain, full_url, score, notes):
        self._draw_score_ring(score)
        label = (
            "မြင့်မားသော ဆိုင်ရာ အန္တရာယ်" if score >= 7
            else "သတိထားရမည်" if score >= 3
            else "ကောင်းမွန်သည် (passive check)"
        )
        self.risk_label_var.set(f"Risk Score: {score}  —  {label}")
        self.risk_domain_var.set(full_url)

        clear_widget(self.risk_text)
        write_section(self.risk_text, "Heuristic Risk Indicators")
        for n in notes:
            tag = "danger" if "⚠" in n else ("ok" if "✓" in n else "muted")
            self.risk_text.insert("end", f"    {n}\n", tag)

        write_section(self.risk_text, "Domain Summary")
        tld = domain.split(".")[-1]
        write_row(self.risk_text, "Domain", domain)
        write_row(self.risk_text, "TLD",
                  f".{tld}" + (" ← suspicious" if tld in SUSPICIOUS_TLDS else ""),
                  "warn" if tld in SUSPICIOUS_TLDS else "val")
        write_row(self.risk_text, "URL length", f"{len(full_url)} chars")

    def _update_whois_tab(self, whois_data: dict):
        clear_widget(self.whois_widget)
        write_section(self.whois_widget, "WHOIS Data")
        if "error" in whois_data:
            self.whois_widget.insert("end", f"\n  {whois_data['error']}\n", "warn")
        else:
            for k, v in whois_data.items():
                write_row(self.whois_widget, k, v)

    def _update_dns_tab(self, dns_data: dict):
        clear_widget(self.dns_widget)
        write_section(self.dns_widget, "DNS Records")
        for k, v in dns_data.items():
            write_row(self.dns_widget, k, v)

    def _update_headers_tab(self, header_data: dict):
        clear_widget(self.hdr_widget)
        write_section(self.hdr_widget, "HTTP Headers (HEAD request)")
        if "error" in header_data:
            self.hdr_widget.insert("end", f"\n  {header_data['error']}\n", "warn")
        else:
            for k, v in header_data.items():
                write_row(self.hdr_widget, k, v)

    # ── Clear ──────────────────────────────────────────────────────────────────
    def _clear(self):
        self.url_var.set("")
        self.status_var.set("URL ထည့်ပြီး စစ်ဆေးရန် button နှိပ်ပါ")
        self.risk_label_var.set("—")
        self.risk_domain_var.set("")
        self.score_canvas.delete("all")
        clear_widget(self.risk_text)
        for attr in ("_w_whois", "_w_dns", "_w_hdr"):
            if hasattr(self, attr):
                clear_widget(getattr(self, attr))
        for w in self.links_inner.winfo_children():
            w.destroy()
