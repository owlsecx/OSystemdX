

from __future__ import annotations
from .deps import Any, Dict, List
from .finding_model import _SEV_COLOR, sev_label
from .registry import PARTIAL, RULES
from .scoring import filter_findings, grade_color, grade_for
from .ui import C, color, err, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * min(score, 10.0) / 10.0))
    g, _ = grade_for(score)
    return color("█" * filled, grade_color(g)) + color("░" * (width - filled), C.DIM)

def render_summary(result: Dict[str, Any]) -> None:
    s = result["summary"]
    section("Summary")
    print(f"  │ Root analysed     : {color(result['root'], C.CYAN)}")
    print(f"  │ Units             : {s['units']}  (services {s['services']}, sockets {s['sockets']}, masked {s['masked']})")
    print(f"  │ Average exposure  : {score_bar(s['average_score'])} {s['average_score']:.2f}")
    print(f"  │ Root services     : {s['root_services']}")
    gl = "  ".join(color(f"{g}:{s['grades'].get(g, 0)}", grade_color(g)) for g in "ABCDEF")
    print(f"  │ Grades            : {gl}")
    sl = "  ".join(color(f"{k}:{v}", _SEV_COLOR[k]) for k, v in s["severity"].items())
    print(f"  │ Findings          : {sl}")
    if not result.get("check_owner"):
        print(f"  │ {color('Owner checks disabled (offline root or config) — world-writable checks still active', C.DIM)}")
    el = result.get("elapsed", 0)
    print(f"  └ {color(f'elapsed {el}s', C.DIM)}")

def render_table(reports: List[Dict[str, Any]], top: int = 0) -> None:
    rows = []
    shown = [r for r in reports if not r["masked"]]
    if top:
        shown = shown[:top]
    for r in shown:
        crit = sum(1 for f in r["findings"] if f["severity"] in ("critical", "high"))
        rows.append([
            color(r["grade"], grade_color(r["grade"]) + C.BOLD),
            f"{r['score']:4.1f}",
            score_bar(r["score"], 10),
            color(r["label"], grade_color(r["grade"])),
            r["name"] + ("" if r["scope"] == "system" else color(f" [user:{r['owner'] or 'global'}]", C.DIM)),
            r["user"] or "-",
            str(crit),
            ", ".join(r.get("missing", [])[:3]),
        ])
    table(["G", "Score", "Exposure", "Label", "Unit", "User", "Hi", "Top missing"], rows, max_col=44)

def render_unit(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    print_header(f"{rep['name']}  —  {rep['score']:.1f}/10  {rep['label']}  (grade {rep['grade']})")
    print(f"  │ Path      : {color(rep['path'], C.CYAN)}")
    if rep["dropins"]:
        for d in rep["dropins"]:
            print(f"  │ Drop-in   : {color(d, C.DIM)}")
    if rep["aliases"]:
        print(f"  │ Aliases   : {', '.join(rep['aliases'])}")
    if rep["kind"] == "service":
        print(f"  │ Runs as   : {rep['user']}")
        print(f"  │ Network   : {'yes' if rep['network'] else 'no'}" + (f"  (sockets: {', '.join(rep['sockets'])})" if rep["sockets"] else ""))
        print(f"  │ Exposure  : {score_bar(rep['score'])} {rep['score']:.1f}  "
              + color(f"(directives {rep['directive_score']:.2f} + risk {rep['penalty']:.2f})", C.DIM))
    if rep["masked"]:
        info("Unit is masked (→ /dev/null); not analysed.")
        return
    for e in rep["errors"]:
        warn(e)
    fs = filter_findings(rep, min_sev)
    if not fs:
        ok("No findings at or above the selected severity.")
    else:
        section(f"Findings ({len(fs)})")
        for f in fs:
            tag = color(" partial", C.DIM) if f["status"] == PARTIAL else ""
            print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)} {color(f['title'], C.WHITE)}{tag}")
            if verbose:
                print(f"         {color(f['detail'], C.DIM)}")
                refs = f"{f['cwe']} · {f['mitre']} · {f['cis']}"
                ev = f"  @ {f['evidence']}" if f["evidence"] else ""
                print(f"         {color(refs + ev, C.DIM)}")
    if rep.get("missing"):
        section("Top missing directives")
        for d in rep["missing"][:8]:
            print(f"  │ {color('+', C.GREEN)} {d}")
    print(color(f"  └ passed {len(rep['passed'])}, not applicable {len(rep['na'])}", C.DIM))

def render_compare(d: Dict[str, Any]) -> None:
    print_header("Snapshot Comparison")
    print(f"  │ A : {d['a']['generated']}  root={d['a']['root']}  avg={d['a']['avg']}")
    print(f"  │ B : {d['b']['generated']}  root={d['b']['root']}  avg={d['b']['avg']}")
    if d["added"]:
        section(f"New units ({len(d['added'])})")
        for a in d["added"][:30]:
            print(f"  │ {color('+', C.GREEN)} {a['unit']}  {a['score']} ({a['grade']})")
    if d["removed"]:
        section(f"Removed units ({len(d['removed'])})")
        for r in d["removed"][:30]:
            print(f"  │ {color('-', C.RED)} {r}")
    if d["regressions"]:
        section(f"Regressions ({len(d['regressions'])})")
        for c in d["regressions"][:30]:
            print(f"  │ {color('▲', C.RED)} {c['unit']}  {c['before']} → {c['after']} "
                  f"({c['grade_before']}→{c['grade_after']})  new: {', '.join(c['new']) or '-'}")
    if d["improvements"]:
        section(f"Improvements ({len(d['improvements'])})")
        for c in d["improvements"][:30]:
            print(f"  │ {color('▼', C.GREEN)} {c['unit']}  {c['before']} → {c['after']}  fixed: {', '.join(c['fixed']) or '-'}")
    if not (d["added"] or d["removed"] or d["changed"]):
        ok("Snapshots are identical.")

def render_rules(category: str = "") -> None:
    rows = []
    for rid, r in RULES.items():
        if category and r["category"] != category:
            continue
        rows.append([color(rid, C.CYAN), sev_label(r["severity"]),
                     str(r["weight"]) if r["scored"] else "risk",
                     r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["Rule", "Severity", "Wt", "Category", "Title", "CWE", "MITRE"], rows, max_col=52)
    print()
    info(f"{len(rows)} rules ({sum(1 for r in RULES.values() if r['scored'])} weighted directives, "
         f"{sum(1 for r in RULES.values() if not r['scored'])} risk checks)")

def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.upper())
    if not r:
        cands = [k for k, v in RULES.items() if rid.lower() in v["title"].lower() or rid.lower() in v["directive"].lower()]
        if len(cands) == 1:
            r = RULES[cands[0]]
        else:
            err(f"Unknown rule '{rid}'." + (f" Did you mean: {', '.join(cands[:6])}" if cands else ""))
            return False
    print_header(f"{r['id']} — {r['title']}")
    print(f"  │ Severity  : {sev_label(r['severity'])}")
    print(f"  │ Type      : {'weighted directive (weight ' + str(r['weight']) + ')' if r['scored'] else 'risk check (penalty)'}")
    print(f"  │ Category  : {r['category']}")
    print(f"  │ Directive : {r['directive']}")
    print(f"  │ Applies   : {', '.join(r['kinds'])}  scope={r['scope']}")
    print(f"  │ CWE       : {r['cwe']}")
    print(f"  │ MITRE     : {r['mitre']}")
    print(f"  │ CIS       : {r['cis']}")
    section("Why it matters")
    wrap_print(r["description"])
    if r["safe"] or r["aggressive"]:
        section("Remediation")
        if r["safe"]:
            print(color("  safe       :", C.GREEN))
            for l in r["safe"].split("\n"):
                print("      " + l)
        if r["aggressive"]:
            print(color("  aggressive :", C.ORANGE))
            for l in r["aggressive"].split("\n"):
                print("      " + l)
    return True
