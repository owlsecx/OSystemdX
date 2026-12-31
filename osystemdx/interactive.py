

from __future__ import annotations
from .accepted import accepted_text
from .recognise import why_unknown
from .accepted import load_accepted
from .accepted import apply_accepted
from .deps import Any, Dict, Optional, datetime, os, re
from .compare import compare_snapshots, load_snapshot
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _SNAP_DIR, save_config
from .constants import __author__, __version__, __website__
from .context import Ctx
from .demo import run_demo
from .discovery import load_single_file
from .export import report_to_json
from .finding_model import SEVERITIES, sev_label
from .override import apply_override_text, generate_override
from .registry import RULES
from .render import explain_rule, render_compare, render_rules, render_summary, render_table, render_unit
from .save import _write_file, offer_clipboard, offer_export, offer_save
from .scoring import GRADE_BANDS, analyze_unit, find_report, find_unit_obj, grade_color, scan, summarize
from .socket_checks import _LISTEN_KEYS
from .ui import C, ask, color, confirm, err, hint, info, ok, print_header, section, spinner_run, stamp, table, warn, wrap_print
from .unit_model import parse_bool

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"result": None}

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def _scan_live(root: Optional[str] = None) -> Dict[str, Any]:
    r = root or CONFIG.get("root", "/")
    if not os.path.isdir(r):
        raise FileNotFoundError(f"root directory not found: {r}")
    res = _without_accepted(spinner_run(lambda: scan(r, bool(CONFIG.get("include_user", True))), "parsing units"))
    _LAST["result"] = res
    return res

def _need_result() -> Optional[Dict[str, Any]]:
    if _LAST["result"] is None:
        info("No scan in memory — scanning now.")
        try:
            return _scan_live()
        except OSError as e:
            err(str(e))
            return None
    return _LAST["result"]

def module_scan() -> None:
    print_header("Full Exposure Scan")
    root = ask("Root directory to analyse", CONFIG.get("root", "/"))
    try:
        res = _scan_live(root)
    except OSError as e:
        err(str(e)); return
    if not res["units"]:
        warn("No .service/.socket units found under this root.")
        return
    render_summary(res)
    print()
    render_table(res["units"], int(CONFIG.get("top", 15)))
    hint("Use 'Unit Detail' or 'Hardened Override' for a specific service.")
    offer_export(res, "scan")

def module_top() -> None:
    print_header("Most Exposed Services")
    res = _need_result()
    if not res:
        return
    n = ask("How many", str(CONFIG.get("top", 15)))
    try:
        top = max(1, int(n))
    except ValueError:
        top = 15
    svcs = [r for r in res["units"] if r["kind"] == "service"]
    render_table(svcs, top)
    section("Most common gaps across all services")
    for rid, cnt in res["summary"]["top_rules"]:
        print(f"  │ {color(rid, C.CYAN)} {RULES[rid]['title']:<52} {color(str(cnt), C.YELLOW)}")

def module_file() -> None:
    print_header("Analyse a Single Unit File")
    p = ask("Path to .service/.socket file").strip("'\"")
    if not p:
        err("No path given."); return
    if not os.path.isfile(os.path.expanduser(p)):
        err(f"Not a file: {p}"); return
    why = why_unknown(os.path.expanduser(p))
    if why:
        err("Not graded: " + why); return
    u = load_single_file(p)
    ctx = Ctx("/", [u], check_owner=False)
    rep = analyze_unit(u, ctx)
    res = _without_accepted({
        "tool": "OSystemdX", "version": __version__, "generated": stamp(utc=True) + "Z",
        "root": "/", "units": [rep], "summary": summarize([rep]), "_ctx": ctx, "elapsed": 0})
    render_unit(res["units"][0], CONFIG.get("min_severity", "info"))
    print(accepted_text(res), end="")
    if confirm("Show hardened override?", True):
        prof = ask("Profile (safe/aggressive)", CONFIG.get("profile", "safe"))
        text = generate_override(u, rep, ctx, prof)
        print()
        print(color(text, C.GREEN))
        offer_save(text, "override.conf")
    offer_export(res, re.sub(r"[^A-Za-z0-9_.-]", "_", u.name))

def module_detail() -> None:
    print_header("Unit Detail")
    res = _need_result()
    if not res:
        return
    name = ask("Unit name (e.g. ssh.service)")
    if not name:
        return
    rep = find_report(res, name)
    if not rep:
        err(f"Unit '{name}' not found."); return
    render_unit(rep, CONFIG.get("min_severity", "info"))
    u = find_unit_obj(res, rep)
    if u is not None and confirm("Show merged sandboxing directives with provenance?"):
        section("Effective directives")
        for sec, kv in u.sections.items():
            for k, vals in kv.items():
                if not vals:
                    continue
                print(f"  │ [{sec}] {color(k, C.CYAN)}={vals[-1][:60]}  {color(u.where(k, sec), C.DIM)}")

def module_override() -> None:
    print_header("Hardened Override Generator")
    res = _need_result()
    if not res:
        return
    name = ask("Unit name")
    rep = find_report(res, name) if name else None
    if not rep or rep["kind"] != "service":
        err("Service not found."); return
    u = find_unit_obj(res, rep)
    if u is None:
        err("Unit object unavailable."); return
    prof = ask("Profile (safe/aggressive)", CONFIG.get("profile", "safe"))
    text = generate_override(u, rep, res["_ctx"], prof)
    print()
    for line in text.splitlines():
        print("  " + color(line, C.DIM if line.startswith("#") else C.GREEN))
    import copy
    uu = copy.deepcopy(u)
    apply_override_text(uu, text, "/etc/systemd/system/" + u.name + ".d/override.conf")
    after = analyze_unit(uu, res["_ctx"])
    print()
    info(f"Projected exposure: {rep['score']:.1f} {rep['label']}  →  "
         f"{after['score']:.1f} {after['label']}")
    offer_save(text, "override.conf")
    offer_clipboard(text)

def module_sockets() -> None:
    print_header("Socket Exposure")
    res = _need_result()
    if not res:
        return
    socks = [r for r in res["units"] if r["kind"] == "socket" and not r["masked"]]
    if not socks:
        info("No socket units found."); return
    ctx: Ctx = res["_ctx"]
    rows = []
    for r in socks:
        u = find_unit_obj(res, r)
        listens = []
        if u:
            for k in _LISTEN_KEYS:
                listens += u.all(k)
        hi = ", ".join(f["rule"] for f in r["findings"])
        rows.append([r["name"], " ".join(listens)[:40], color(hi or "ok", C.ORANGE if hi else C.GREEN)])
    _ = ctx
    table(["Socket", "Listen", "Findings"], rows)

def module_risks() -> None:
    print_header("Secrets & Exec-Path Risks")
    res = _need_result()
    if not res:
        return
    cats = {"secrets", "exec", "integrity", "privilege"}
    n = 0
    for r in res["units"]:
        fs = [f for f in r["findings"] if not f["scored"] and f["category"] in cats]
        if not fs:
            continue
        print(f"\n  {color(r['name'], C.CYAN + C.BOLD)}  ({r['score']:.1f})")
        for f in fs:
            n += 1
            print(f"  {sev_label(f['severity'])} {f['rule']} {f['title']}")
            print(f"         {color(f['detail'], C.DIM)}")
    if not n:
        ok("No secret, exec-path or integrity risks found.")

def module_compare() -> None:
    print_header("Compare Two Snapshots")
    a = ask("Snapshot A (older JSON)").strip("'\"")
    b = ask("Snapshot B (newer JSON)").strip("'\"")
    if not a or not b:
        err("Two snapshot paths required."); return
    sa, sb = load_snapshot(a), load_snapshot(b)
    if not sa or not sb:
        return
    render_compare(compare_snapshots(sa, sb))

def module_snapshot() -> None:
    print_header("Save Snapshot")
    res = _need_result()
    if not res:
        return
    _SNAP_DIR.mkdir(parents=True, exist_ok=True)
    p = _SNAP_DIR / f"snapshot-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    if _write_file(p, report_to_json(res)):
        hint("Compare later with: OSystemdX --compare OLD.json NEW.json")

def module_rules() -> None:
    print_header("Rule Catalog")
    render_rules()

def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule id or keyword (e.g. SDX-023, Seccomp)")
    if rid:
        explain_rule(rid)

def module_demo() -> None:
    rc = run_demo(True)
    if rc:
        warn(f"Demo exit code {rc}")

def module_settings() -> None:
    print_header("Settings")
    keys = list(_DEFAULT_CONFIG.keys())
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)} {k:<14} = {color(str(CONFIG[k]), C.CYAN)}")
    print()
    ch = ask("Setting number to change (Enter to keep)")
    if not ch:
        return
    try:
        k = keys[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice."); return
    cur = CONFIG[k]
    v = ask(f"New value for {k}", str(cur))
    if isinstance(cur, bool):
        b = parse_bool(v)
        if b is None:
            err("Enter yes/no."); return
        CONFIG[k] = b
    elif isinstance(cur, int):
        try:
            CONFIG[k] = int(v)
        except ValueError:
            err("Enter a number."); return
    else:
        if k in ("min_severity",) and v not in SEVERITIES:
            err(f"Must be one of {', '.join(SEVERITIES)}"); return
        if k == "fail_on" and v not in SEVERITIES + ["none"]:
            err("Must be a severity or 'none'"); return
        if k == "profile" and v not in ("safe", "aggressive"):
            err("Must be safe or aggressive"); return
        CONFIG[k] = v
    if save_config(CONFIG):
        ok(f"Saved {k} → {CONFIG[k]}  ({_CONFIG_FILE})")

def module_about() -> None:
    print_header("About OSystemdX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Scoring model")
    wrap_print("Exposure = 10 × (weight of missing directives ÷ weight of applicable directives), "
               "partial settings count half; risk checks then add a penalty "
               "(critical +2.5, high +1.2, medium +0.5, low +0.15), capped at 10.0.")
    for lim, g, lbl in GRADE_BANDS:
        print(f"  │ {color(g, grade_color(g))}  < {min(lim, 10.0):4.1f}  {lbl}")
    print()
    hint("Read-only: OSystemdX never writes to, reloads or restarts the analysed system.")
    hint("Complements OCronAudit (persistence) — this tool scores hardening, not persistence.")
