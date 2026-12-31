

from __future__ import annotations
from pathlib import Path
from .accepted import accepted_text
from .accepted import apply_accepted
from .accepted import load_accepted
from .recognise import known_only
from .ui import _strip_ansi
import io
import contextlib
from . import ui
from .deps import Any, Dict, List, Optional, Path, argparse, json, os, sys, traceback
from .compare import compare_snapshots, load_snapshot
from .config import CONFIG
from .constants import __version__, __website__
from .context import Ctx
from .demo import run_demo
from .discovery import discover, load_single_file
from .export import EXPORTERS, report_to_txt
from .finding_model import SEVERITIES
from .menu import main_menu
from .override import generate_override
from .paths import norm_root
from .render import explain_rule, render_compare, render_rules, render_summary, render_table, render_unit
from .scoring import analyze_unit, exceeds, find_report, find_unit_obj, summarize
from .ui import C, banner, color, stamp

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSystemdX --scan                              score every unit on this host
  OSystemdX --root /mnt/image --scan --top 20   offline image, 20 worst services
  OSystemdX --unit ./myapp.service              single file (+ myapp.service.d/)
  OSystemdX --override nginx.service --profile aggressive > override.conf
  OSystemdX --scan --format json -o before.json
  OSystemdX --scan -o report.html --accept accepted.json
  OSystemdX --compare before.json after.json
  OSystemdX --scan --format sarif -o osx.sarif --fail-on high
  OSystemdX --explain SDX-023 | --list-rules | --demo

exit codes: 0 ok · 1 error · 2 --fail-on threshold hit · 3 demo check failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt(result: Dict[str, Any], fmt: str, min_sev: str) -> str:
    return EXPORTERS.get(fmt, report_to_txt)(result, min_sev)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OSystemdX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Offline systemd service sandboxing & exposure scorer (read-only).")
    parser.add_argument("--root", metavar="DIR", help="analyse an alternate root / mounted image (default /)")
    parser.add_argument("--unit", metavar="FILE", action="append", help="analyse a unit file (repeatable)")
    parser.add_argument("--scan", action="store_true", help="scan all system (+user) units")
    parser.add_argument("--no-user", action="store_true", help="skip user units")
    parser.add_argument("--top", type=int, metavar="N", help="show only the N most exposed units")
    parser.add_argument("--override", metavar="UNIT", help="print a hardened drop-in for UNIT")
    parser.add_argument("--profile", choices=["safe", "aggressive"], help="override profile")
    parser.add_argument("--compare", nargs=2, metavar=("A.json", "B.json"), help="compare two JSON snapshots")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES + ["none"], help="exit 2 if a finding ≥ severity exists")
    parser.add_argument("--format", choices=list(EXPORTERS), default=None, help="output format")
    parser.add_argument("--txt", action="store_const", const="txt", dest="format", help="same as --format txt")
    parser.add_argument("--md", action="store_const", const="md", dest="format", help="same as --format md")
    parser.add_argument("--json", action="store_const", const="json", dest="format", help="same as --format json")
    parser.add_argument("--csv", action="store_const", const="csv", dest="format", help="same as --format csv")
    parser.add_argument("--sarif", action="store_const", const="sarif", dest="format", help="same as --format sarif")
    parser.add_argument("--html", action="store_const", const="html", dest="format", help="same as --format html")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to a file; its ending decides the format")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--list-rules", action="store_true", help="list all rules")
    parser.add_argument("--explain", metavar="RULE", help="explain a rule")
    parser.add_argument("--demo", action="store_true", help="run the self-test demo")
    parser.add_argument("--no-owner-check", action="store_true", help="do not flag non-root ownership")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OSystemdX {__version__} — {__website__}")
    a = parser.parse_args(argv)

    if a.no_color:
        ui._NO_COLOR = True
    min_sev = a.min_severity or CONFIG.get("min_severity", "info")
    fail_on = a.fail_on or CONFIG.get("fail_on", "none")
    profile = a.profile or CONFIG.get("profile", "safe")

    by_name = Path(a.output).suffix.lower().lstrip(".") if a.output else ""
    if not a.format and by_name in EXPORTERS:
        a.format = by_name
    accepted = []
    if a.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(a.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List = []

    if a.list_rules:
        render_rules(); return 0
    if a.explain:
        return 0 if explain_rule(a.explain) else 1
    if a.demo:
        if not a.output:
            return run_demo(True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(True)
        return _emit(_strip_ansi(buf.getvalue()), a.output) or rc
    if a.compare:
        sa, sb = load_snapshot(a.compare[0]), load_snapshot(a.compare[1])
        if not sa or not sb:
            return 1
        d = compare_snapshots(sa, sb)
        if a.format == "json":
            rc = _emit(json.dumps(d, indent=2), a.output)
        else:
            render_compare(d); rc = 0
        if fail_on != "none" and d["regressions"]:
            return 2
        return rc

    root = norm_root(a.root or CONFIG.get("root", "/"))
    if a.root and not os.path.isdir(root):
        print(f"[ERROR] root not found: {root}", file=sys.stderr); return 1
    check_owner = None if not a.no_owner_check else False

    if a.unit:
        units = []
        for p in a.unit:
            if not os.path.isfile(os.path.expanduser(p)):
                print(f"[ERROR] not a file: {p}", file=sys.stderr); return 1
        for p in known_only(a.unit, skipped):
            units.append(load_single_file(p))
        for p, why in skipped:
            print(f"[ERROR] not graded: {p} ({why})", file=sys.stderr)
        if not units:
            return 1
        ctx = Ctx("/", units, check_owner=False if check_owner is None else check_owner)
        reps = sorted((analyze_unit(u, ctx) for u in units), key=lambda r: -r["score"])
        result = {"tool": "OSystemdX", "version": __version__, "generated": stamp(utc=True) + "Z",
                  "root": "/", "check_owner": ctx.check_owner, "elapsed": 0,
                  "units": reps, "summary": summarize(reps), "_ctx": ctx}
    elif a.scan or a.override or a.root or a.top or a.format:
        units = discover(root, not a.no_user and bool(CONFIG.get("include_user", True)))
        ctx = Ctx(root, units, check_owner)
        reps = sorted((analyze_unit(u, ctx) for u in units), key=lambda r: (-r["score"], r["name"]))
        result = {"tool": "OSystemdX", "version": __version__, "generated": stamp(utc=True) + "Z",
                  "root": root, "check_owner": ctx.check_owner, "elapsed": 0,
                  "units": reps, "summary": summarize(reps), "_ctx": ctx}
    else:
        parser.print_help(); return 0

    if not result["units"]:
        print(f"[ERROR] nothing to audit: no unit file under {root}", file=sys.stderr)
        return 1
    if accepted:
        result = apply_accepted(result, accepted)

    if a.override:
        rep = find_report(result, a.override)
        if not rep or rep["kind"] != "service":
            print(f"[ERROR] service not found: {a.override}", file=sys.stderr); return 1
        u = find_unit_obj(result, rep)
        if u is None:
            print("[ERROR] unit unavailable", file=sys.stderr); return 1
        return _emit(generate_override(u, rep, result["_ctx"], profile), a.output)

    if a.top:
        result["units"] = [r for r in result["units"] if not r["masked"]][:a.top]
    if a.format and a.format != "txt" or a.output:
        rc = _emit(_fmt(result, a.format or "txt", min_sev), a.output)
    else:
        banner() if not ui._NO_COLOR else None
        render_summary(result)
        print()
        render_table(result["units"], a.top or 0)
        if len(result["units"]) <= 3 or a.unit:
            for r in result["units"]:
                render_unit(r, min_sev)
        print(accepted_text(result), end="")
        rc = 0
    if rc == 0 and exceeds(result["units"], fail_on):
        print(f"[!] findings at or above '{fail_on}' present — exit 2", file=sys.stderr)
        return 2
    return rc or (1 if skipped else 0)
