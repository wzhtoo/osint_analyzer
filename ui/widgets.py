"""
widgets.py
Reusable Tkinter widget factory helpers for the OSINT app.
"""

import tkinter as tk
from tkinter import scrolledtext
from utils.constants import CARD, FG, ACCENT, FG2, OK, WARN, DANGER, MUTED, MONO


def make_text_widget(parent: tk.Widget) -> scrolledtext.ScrolledText:
    """Dark-themed scrolled text area with pre-configured tags."""
    w = scrolledtext.ScrolledText(
        parent,
        bg=CARD, fg=FG, insertbackground=FG,
        relief="flat", font=(MONO, 10),
        wrap="word", padx=14, pady=12,
        selectbackground=ACCENT,
    )
    w.pack(fill="both", expand=True, padx=10, pady=10)
    w.tag_configure("heading", foreground=ACCENT, font=(MONO, 10, "bold"))
    w.tag_configure("ok",      foreground=OK)
    w.tag_configure("warn",    foreground=WARN)
    w.tag_configure("danger",  foreground=DANGER)
    w.tag_configure("muted",   foreground=MUTED)
    w.tag_configure("key",     foreground=FG2)
    w.tag_configure("val",     foreground=FG)
    w.tag_configure("link",    foreground=ACCENT, underline=True)
    return w


def write_row(widget: scrolledtext.ScrolledText, label: str, value: str, tag: str = "val"):
    """Write a key-value row into a text widget."""
    widget.insert("end", f"  {label:<22}", "key")
    widget.insert("end", f"{value}\n", tag)


def write_section(widget: scrolledtext.ScrolledText, title: str):
    """Write a section heading into a text widget."""
    widget.insert("end", f"\n  ── {title} ──\n", "heading")


def clear_widget(widget: scrolledtext.ScrolledText):
    widget.config(state="normal")
    widget.delete("1.0", "end")
