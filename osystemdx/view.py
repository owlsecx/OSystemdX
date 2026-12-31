from __future__ import annotations

from typing import Any, Callable, Dict, List

from .scoring import grade_for, rescore_unit, summarize

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(unit: Dict[str, Any], f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": str(unit["path"]), "line": 0,
            "target": unit["name"], "evidence": str(f.get("evidence") or ""), "detail": str(f.get("detail") or ""),
            "fix": f"set {f['directive']}" if f.get("directive") and f["scored"] else "",
            "refs": " / ".join(x for x in (f.get("cwe"), f.get("mitre"), f.get("cis")) if x and x != "-")}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(u, f) for u in rep["units"] for f in u["findings"]]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    units = [u if u["masked"] else rescore_unit(u, [f for f in u["findings"] if keep(_plain(u, f))])
             for u in rep["units"]]
    units.sort(key=lambda u: (-u["score"], u["name"]))
    return dict(rep, units=units, summary=summarize(units))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    mean = rep["summary"]["average_score"]
    return {"generated": rep["generated"], "root": "" if rep["root"] == "/" else rep["root"], "score": mean,
            "grade": grade_for(mean)[0],
            "targets": [[u["name"], u["user"] or "–", f"{u['score']:.1f} {u['grade']}"] for u in rep["units"]
                        if not u["masked"]], "notes": [n for u in rep["units"] for n in u["errors"]][:20]}
