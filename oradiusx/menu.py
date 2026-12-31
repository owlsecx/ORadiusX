from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import _module_audit_file, _module_audit_home, module_about, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_secret_check, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit raddb Tree",     "radiusd.conf + clients + mods + sites"),
    ("2",  C.GREEN,   "Audit clients.conf",   "secrets, networks, Message-Authenticator"),
    ("3",  C.GREEN,   "Audit EAP Module",     "methods, TLS, ciphers, key password"),
    ("4",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("5",  C.GREEN,   "Scan This Host",       "find raddb trees locally (read-only)"),
    ("6",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("7",  C.CYAN,    "Secret Checker",       "rate / generate a shared secret"),
    ("8",  C.MAGENTA, "Hardened Templates",   "secure FreeRADIUS baselines"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened trees"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": _module_audit_home,
    "2": lambda: _module_audit_file("clients"),
    "3": lambda: _module_audit_file("eap"),
    "4": module_audit_root,
    "5": module_scan_local,
    "6": module_category_view,
    "7": module_secret_check,
    "8": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
