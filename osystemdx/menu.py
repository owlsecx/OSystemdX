

from __future__ import annotations
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_compare, module_demo, module_detail, module_explain, module_file, module_override, module_risks, module_rules, module_scan, module_settings, module_snapshot, module_sockets, module_top
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Scan",           "all units, scores, grades"),
    ("2",  C.GREEN,   "Top Exposed",         "worst services + common gaps"),
    ("3",  C.CYAN,    "Unit Detail",         "findings, provenance, missing"),
    ("4",  C.CYAN,    "Analyse Unit File",   "a single .service/.socket file"),
    ("5",  C.CYAN,    "Hardened Override",   "safe / aggressive override.conf"),
    ("6",  C.CYAN,    "Socket Exposure",     "0.0.0.0 listeners, modes, limits"),
    ("7",  C.CYAN,    "Secrets & Exec Risks", "env secrets, writable binaries"),
    ("8",  C.MAGENTA, "Save Snapshot",       "JSON baseline for compare"),
    ("9",  C.MAGENTA, "Compare Snapshots",   "score deltas, new / fixed"),
    ("10", C.BLUE,    "Rule Catalog",        "all rules with CWE / MITRE"),
    ("11", C.BLUE,    "Explain Rule",        "rationale and remediation"),
    ("12", C.BLUE,    "Self-Test Demo",      "weak vs hardened unit trees"),
    ("S",  C.YELLOW,  "Settings",            "root, severity, profile ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_scan,
    "2":  module_top,
    "3":  module_detail,
    "4":  module_file,
    "5":  module_override,
    "6":  module_sockets,
    "7":  module_risks,
    "8":  module_snapshot,
    "9":  module_compare,
    "10": module_rules,
    "11": module_explain,
    "12": module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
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
                print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
