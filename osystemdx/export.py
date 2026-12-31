

from __future__ import annotations
from .accepted import accepted_text
from .html_report import report_to_html
from .deps import Any, Callable, Dict, List, csv, io, json, re
from .constants import __version__, __website__
from .registry import RULES
from .scoring import filter_findings

# ═══════════════════════════════════════════════════════════════
# EXPORTS (TXT / MD / JSON / CSV / SARIF)
# ═══════════════════════════════════════════════════════════════

def _units_for_export(result: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    out = []
    for r in result["units"]:
        rr = dict(r)
        rr["findings"] = filter_findings(r, min_sev)
        out.append(rr)
    return out

def report_to_txt(result: Dict[str, Any], min_sev: str = "info") -> str:
    b = io.StringIO()
    s = result["summary"]
    b.write(f"OSystemdX {__version__} — systemd exposure report\n")
    b.write(f"Generated : {result['generated']}\nRoot      : {result['root']}\n")
    b.write(f"Units     : {s['units']} (services {s['services']}, sockets {s['sockets']}, masked {s['masked']})\n")
    b.write(f"Average   : {s['average_score']:.2f}   Root services: {s['root_services']}\n")
    b.write("Grades    : " + " ".join(f"{g}={s['grades'].get(g, 0)}" for g in "ABCDEF") + "\n")
    b.write("=" * 72 + "\n")
    for r in _units_for_export(result, min_sev):
        if r["masked"]:
            b.write(f"\n{r['name']}  MASKED\n")
            continue
        b.write(f"\n{r['name']}  score={r['score']:.1f}  grade={r['grade']}  {r['label']}  user={r['user'] or '-'}\n")
        b.write(f"  path: {r['path']}\n")
        for d in r["dropins"]:
            b.write(f"  drop-in: {d}\n")
        for f in r["findings"]:
            b.write(f"  [{f['severity'].upper():<8}] {f['rule']} {f['title']}\n")
            b.write(f"             {f['detail']}\n")
            b.write(f"             {f['cwe']} | {f['mitre']} | {f['cis']}\n")
        if r.get("missing"):
            b.write("  missing: " + ", ".join(r["missing"][:8]) + "\n")
    return b.getvalue() + accepted_text(result)

def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|")

def report_to_md(result: Dict[str, Any], min_sev: str = "info") -> str:
    s = result["summary"]
    lines = [f"# OSystemdX report — `{result['root']}`", "",
             f"*Generated {result['generated']} by OSystemdX {__version__} ({__website__})*", "",
             "| Metric | Value |", "|---|---|",
             f"| Units | {s['units']} |", f"| Services | {s['services']} |",
             f"| Sockets | {s['sockets']} |", f"| Average exposure | {s['average_score']:.2f} |",
             f"| Root services | {s['root_services']} |", "",
             "## Units", "", "| Grade | Score | Label | Unit | User | Top missing |",
             "|---|---|---|---|---|---|"]
    units = _units_for_export(result, min_sev)
    for r in units:
        if r["masked"]:
            continue
        miss = _md_escape(", ".join(r.get("missing", [])[:3]))
        lines.append(f"| {r['grade']} | {r['score']:.1f} | {r['label']} | `{r['name']}` | {r['user'] or '-'} | {miss} |")
    lines.append("")
    lines.append("## Findings")
    for r in units:
        if r["masked"] or not r["findings"]:
            continue
        lines += ["", f"### `{r['name']}` — {r['score']:.1f} ({r['label']})", "",
                  "| Severity | Rule | Title | Detail | CWE | MITRE |", "|---|---|---|---|---|---|"]
        for f in r["findings"]:
            lines.append(f"| {f['severity']} | {f['rule']} | {_md_escape(f['title'])} | "
                         f"{_md_escape(f['detail'])} | {f['cwe']} | {f['mitre']} |")
    return "\n".join(lines) + "\n" + accepted_text(result, "md")

def _jsonable(result: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in result.items() if not k.startswith("_")}

def report_to_json(result: Dict[str, Any], min_sev: str = "info") -> str:
    d = _jsonable(result)
    d["units"] = _units_for_export(result, min_sev)
    return json.dumps(d, indent=2, default=str)

def report_to_csv(result: Dict[str, Any], min_sev: str = "info") -> str:
    b = io.StringIO()
    w = csv.writer(b)
    w.writerow(["unit", "scope", "owner", "score", "grade", "label", "user", "rule",
                "severity", "status", "title", "detail", "directive", "cwe", "mitre", "cis", "evidence"])
    for r in _units_for_export(result, min_sev):
        if not r["findings"]:
            w.writerow([r["name"], r["scope"], r["owner"], r["score"], r["grade"], r["label"],
                        r["user"], "", "", "", "", "", "", "", "", "", ""])
        for f in r["findings"]:
            w.writerow([r["name"], r["scope"], r["owner"], r["score"], r["grade"], r["label"],
                        r["user"], f["rule"], f["severity"], f["status"], f["title"], f["detail"],
                        f["directive"], f["cwe"], f["mitre"], f["cis"], f["evidence"]])
    return b.getvalue()

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}

def report_to_sarif(result: Dict[str, Any], min_sev: str = "info") -> str:
    rules = []
    for rid, r in RULES.items():
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", r["title"].title())[:60],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["description"]},
            "help": {"text": (r["safe"] or r["aggressive"] or r["description"])},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"tags": ["security", "systemd", r["category"], r["cwe"], r["mitre"]],
                           "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                 "low": "2.5", "info": "0.5"}[r["severity"]]},
        })
    results = []
    for r in _units_for_export(result, min_sev):
        for f in r["findings"]:
            loc = f["evidence"] or r["path"]
            m = re.match(r"^(.*?):(\d+)$", loc)
            region: Dict[str, Any] = {}
            uri = loc
            if m:
                uri = m.group(1)
                region = {"startLine": int(m.group(2))}
            pl: Dict[str, Any] = {"artifactLocation": {"uri": uri.lstrip("/")}}
            if region:
                pl["region"] = region
            results.append({
                "ruleId": f["rule"], "level": _SARIF_LEVEL[f["severity"]],
                "message": {"text": f"{r['name']}: {f['title']} — {f['detail']}"},
                "locations": [{"physicalLocation": pl}],
                "properties": {"unit": r["name"], "score": r["score"], "severity": f["severity"]},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OSystemdX", "version": __version__,
                                      "informationUri": f"https://{__website__}", "rules": rules}},
                  "results": results,
                  "originalUriBaseIds": {"ROOT": {"uri": "file://" + result["root"].rstrip("/") + "/"}}}],
    }
    return json.dumps(doc, indent=2)

EXPORTERS: Dict[str, Callable[[Dict[str, Any], str], str]] = {
    "txt": report_to_txt, "md": report_to_md, "json": report_to_json,
    "csv": report_to_csv, "sarif": report_to_sarif,
    "html": report_to_html,
}
