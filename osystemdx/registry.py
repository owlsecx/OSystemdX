

from __future__ import annotations

from typing import TYPE_CHECKING as _TYPE_CHECKING

from .deps import Any, Callable, Dict, Optional, Tuple
from .context import Ctx
from .unit_model import Unit

if _TYPE_CHECKING:
    from .context import Facts

# ═══════════════════════════════════════════════════════════════
# RULE REGISTRY
# ═══════════════════════════════════════════════════════════════

RULES: Dict[str, Dict[str, Any]] = {}
_CHECKS: Dict[str, Callable[[Unit, "Facts", Ctx], Optional[Tuple[str, str, str]]]] = {}

PASS, PARTIAL, FAIL, NA = "pass", "partial", "fail", "na"

def rule(rid: str, title: str, severity: str, weight: float, category: str,
         directive: str, cwe: str, mitre: str, cis: str, desc: str,
         safe: str = "", aggressive: str = "", kinds: Tuple[str, ...] = ("service",),
         scope: str = "any", scored: bool = True) -> Callable[[Any], Any]:
    """Register a check. Scored rules feed the weighted exposure; risk rules add penalties."""
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        RULES[rid] = {
            "id": rid, "title": title, "severity": severity, "weight": weight,
            "category": category, "directive": directive, "cwe": cwe,
            "mitre": mitre, "cis": cis, "description": desc,
            "safe": safe, "aggressive": aggressive, "kinds": kinds,
            "scope": scope, "scored": scored,
        }
        _CHECKS[rid] = fn
        return fn
    return deco

def _b(u: Unit, key: str) -> Tuple[str, str, str]:
    """Simple boolean directive check."""
    if u.flag(key):
        return (PASS, f"{key}=yes", u.where(key))
    v = u.get(key)
    return (FAIL, f"{key} is {'set to ' + v if v else 'not set'}", u.where(key))
