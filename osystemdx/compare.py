

from __future__ import annotations
from .deps import Any, Dict, Optional, Path, json
from .ui import err

# ═══════════════════════════════════════════════════════════════
# SNAPSHOT COMPARE
# ═══════════════════════════════════════════════════════════════

def load_snapshot(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(Path(path).expanduser(), "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        err(f"Cannot load snapshot {path}: {e}")
        return None
    if not isinstance(data, dict) or "units" not in data:
        err(f"{path} is not an OSystemdX JSON report")
        return None
    return data

def compare_snapshots(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    def key(r: Dict[str, Any]) -> str:
        return f"{r.get('scope', 'system')}:{r.get('owner', '')}:{r['name']}"
    ma = {key(r): r for r in a.get("units", [])}
    mb = {key(r): r for r in b.get("units", [])}
    added = sorted(k for k in mb if k not in ma)
    removed = sorted(k for k in ma if k not in mb)
    changed = []
    for k in sorted(set(ma) & set(mb)):
        ra, rb = ma[k], mb[k]
        fa = {f["rule"] for f in ra.get("findings", [])}
        fb = {f["rule"] for f in rb.get("findings", [])}
        d = round(float(rb.get("score", 0)) - float(ra.get("score", 0)), 1)
        if d or fa != fb or ra.get("dropins") != rb.get("dropins"):
            changed.append({
                "unit": k, "before": ra.get("score", 0), "after": rb.get("score", 0),
                "delta": d, "grade_before": ra.get("grade"), "grade_after": rb.get("grade"),
                "new": sorted(fb - fa), "fixed": sorted(fa - fb),
                "dropins_changed": ra.get("dropins") != rb.get("dropins"),
            })
    changed.sort(key=lambda c: -c["delta"])
    sa, sb = a.get("summary", {}), b.get("summary", {})
    return {
        "a": {"generated": a.get("generated"), "root": a.get("root"), "avg": sa.get("average_score")},
        "b": {"generated": b.get("generated"), "root": b.get("root"), "avg": sb.get("average_score")},
        "added": [{"unit": k, "score": mb[k].get("score"), "grade": mb[k].get("grade")} for k in added],
        "removed": removed, "changed": changed,
        "regressions": [c for c in changed if c["delta"] > 0 or c["new"]],
        "improvements": [c for c in changed if c["delta"] < 0 and not c["new"]],
    }
