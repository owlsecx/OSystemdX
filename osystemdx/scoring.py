

from __future__ import annotations
from .deps import Any, Callable, Dict, List, Optional, Tuple, os, re, time
from .constants import __version__
from .context import Ctx, Facts
from .discovery import discover
from .finding_model import SEVERITIES, _RISK_PENALTY, _SEV_RANK, downgrade, sev_at_least
from .paths import norm_root
from .registry import FAIL, NA, PARTIAL, PASS, RULES, _CHECKS
from . import directives  # registers the @rule checks
from .ui import C, stamp
from .unit_model import Unit

# ═══════════════════════════════════════════════════════════════
# SCORING ENGINE
# ═══════════════════════════════════════════════════════════════

GRADE_BANDS: List[Tuple[float, str, str]] = [
    (1.5,  "A", "SAFE"),
    (3.0,  "B", "OK"),
    (5.0,  "C", "MEDIUM"),
    (7.0,  "D", "EXPOSED"),
    (8.8,  "E", "UNSAFE"),
    (10.01, "F", "UNSAFE"),
]

def grade_for(score: float) -> Tuple[str, str]:
    for lim, g, lbl in GRADE_BANDS:
        if score < lim:
            return g, lbl
    return "F", "UNSAFE"

def grade_color(g: str) -> str:
    return {"A": C.GREEN, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE,
            "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

_SEV_OVERRIDE_RE = re.compile(r"^\[(critical|high|medium|low|info)\]\s*")

def _rule_applies(r: Dict[str, Any], u: Unit) -> bool:
    if u.kind not in r["kinds"]:
        return False
    if r["scope"] == "system" and u.scope != "system":
        return False
    return True

def analyze_unit(u: Unit, ctx: Ctx) -> Dict[str, Any]:
    """Run every applicable rule on a unit and compute its exposure."""
    rep: Dict[str, Any] = {
        "name": u.name, "kind": u.kind, "scope": u.scope, "owner": u.owner,
        "path": u.path, "dropins": list(u.dropins), "aliases": list(u.aliases),
        "masked": u.masked, "template": u.template, "errors": list(u.parse_errors),
        "user": "", "findings": [], "passed": [], "na": [],
        "score": 0.0, "grade": "A", "label": "SAFE", "directive_score": 0.0,
        "penalty": 0.0, "network": False, "sockets": [],
    }
    if u.masked:
        rep["label"] = "MASKED"
        rep["grade"] = "-"
        return rep
    facts = Facts(u, ctx) if u.kind == "service" else None
    if facts:
        rep["user"] = "DynamicUser" if facts.dynamic else (facts.user or ("root" if u.scope == "system" else "(session user)"))
        rep["network"] = facts.network
        rep["sockets"] = [s.name for s in facts.sockets]
    total_w = 0.0
    bad_w = 0.0
    penalty = 0.0
    for rid, r in RULES.items():
        if not _rule_applies(r, u):
            continue
        try:
            res = _CHECKS[rid](u, facts, ctx)  # type: ignore[arg-type]
        except Exception as e:  # never let one rule kill a scan
            rep["errors"].append(f"{rid}: {e}")
            continue
        if res is None:
            continue
        status, detail, evidence = res
        weight = float(r["weight"])
        if rid == "SDX-007" and facts and facts.network:
            weight = 1.0
        if status == NA:
            rep["na"].append(rid)
            continue
        if r["scored"]:
            total_w += weight
        if status == PASS:
            rep["passed"].append(rid)
            continue
        sev = r["severity"]
        m = _SEV_OVERRIDE_RE.match(detail)
        if m:
            sev = m.group(1)
            detail = detail[m.end():]
        if status == PARTIAL:
            sev = downgrade(sev)
        if r["scored"]:
            bad_w += weight * (0.5 if status == PARTIAL else 1.0)
        else:
            penalty += _RISK_PENALTY.get(sev, 0.0)
        rep["findings"].append({
            "rule": rid, "title": r["title"], "severity": sev, "status": status,
            "detail": detail, "evidence": evidence, "directive": r["directive"],
            "category": r["category"], "weight": weight if r["scored"] else 0.0,
            "scored": r["scored"], "cwe": r["cwe"], "mitre": r["mitre"], "cis": r["cis"],
        })
    if u.kind == "service" and total_w:
        dscore = 10.0 * bad_w / total_w
    else:
        dscore = 0.0
    score = min(10.0, round(dscore + min(penalty, 3.5), 1))
    rep["weight_total"] = total_w
    rep["directive_score"] = round(dscore, 2)
    rep["penalty"] = round(penalty, 2)
    rep["score"] = score
    rep["grade"], rep["label"] = grade_for(score)
    rep["findings"].sort(key=lambda x: (-_SEV_RANK.get(x["severity"], 0), -x["weight"], x["rule"]))
    rep["missing"] = [x["directive"] for x in sorted(
        (x for x in rep["findings"] if x["scored"]), key=lambda x: -x["weight"] * (1 if x["status"] == FAIL else 0.5))]
    return rep

def scan(root: str = "/", include_user: bool = True, units: Optional[List[Unit]] = None,
         progress: Optional[Callable[[int, int, str], None]] = None) -> Dict[str, Any]:
    t0 = time.time()
    root = norm_root(root)
    if units is None:
        units = discover(root, include_user, progress)
    ctx = Ctx(root, units)
    reports = [analyze_unit(u, ctx) for u in units]
    reports.sort(key=lambda r: (-r["score"], r["name"]))
    return {
        "tool": "OSystemdX", "version": __version__, "generated": stamp(utc=True) + "Z",
        "host": os.uname().nodename if hasattr(os, "uname") else "",
        "root": root, "check_owner": ctx.check_owner,
        "elapsed": round(time.time() - t0, 2),
        "units": reports, "summary": summarize(reports),
        "_ctx": ctx,
    }

def summarize(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    svc = [r for r in reports if r["kind"] == "service" and not r["masked"]]
    grades: Dict[str, int] = {}
    for r in svc:
        grades[r["grade"]] = grades.get(r["grade"], 0) + 1
    sev: Dict[str, int] = {s: 0 for s in SEVERITIES}
    rule_hits: Dict[str, int] = {}
    for r in reports:
        for f in r["findings"]:
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
            rule_hits[f["rule"]] = rule_hits.get(f["rule"], 0) + 1
    avg = round(sum(r["score"] for r in svc) / len(svc), 2) if svc else 0.0
    return {
        "units": len(reports), "services": len(svc),
        "sockets": len([r for r in reports if r["kind"] == "socket"]),
        "masked": len([r for r in reports if r["masked"]]),
        "average_score": avg, "grades": grades, "severity": sev,
        "root_services": len([r for r in svc if r["user"] == "root"]),
        "top_rules": sorted(rule_hits.items(), key=lambda kv: -kv[1])[:10],
    }

def filter_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in rep["findings"] if sev_at_least(f["severity"], min_sev)]

def worst_severity(reports: List[Dict[str, Any]]) -> str:
    w = "info"
    for r in reports:
        for f in r["findings"]:
            if _SEV_RANK[f["severity"]] > _SEV_RANK[w]:
                w = f["severity"]
    return w

def exceeds(reports: List[Dict[str, Any]], fail_on: str) -> bool:
    if fail_on in ("none", "", None):
        return False
    return any(sev_at_least(f["severity"], fail_on) for r in reports for f in r["findings"])

def rescore_unit(rep: Dict[str, Any], kept: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The unit with only the findings of `kept`; accepted directives count as fulfilled."""
    bad = sum(f["weight"] * (0.5 if f["status"] == PARTIAL else 1.0) for f in kept if f["scored"])
    penalty = sum(_RISK_PENALTY.get(f["severity"], 0.0) for f in kept if not f["scored"])
    total = float(rep.get("weight_total") or 0)
    dscore = 10.0 * bad / total if rep["kind"] == "service" and total else 0.0
    score = min(10.0, round(dscore + min(penalty, 3.5), 1))
    grade, label = grade_for(score)
    missing = [f["directive"] for f in kept if f["scored"]]
    return dict(rep, findings=kept, score=score, grade=grade, label=label, penalty=round(penalty, 2),
                directive_score=round(dscore, 2), missing=[d for d in rep.get("missing") or [] if d in missing])


def find_report(result: Dict[str, Any], name: str) -> Optional[Dict[str, Any]]:
    n = name.strip()
    cands = [r for r in result["units"] if r["name"] == n or r["name"] == n + ".service"
             or n in r["aliases"]]
    if not cands:
        cands = [r for r in result["units"] if n in r["name"]]
    return cands[0] if cands else None

def find_unit_obj(result: Dict[str, Any], rep: Dict[str, Any]) -> Optional[Unit]:
    ctx: Optional[Ctx] = result.get("_ctx")
    if ctx is None:
        return None
    return ctx.by_name.get((rep["scope"] + ":" + rep["owner"], rep["name"]))
