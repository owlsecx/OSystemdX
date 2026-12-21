

from __future__ import annotations
from .deps import Dict, List
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

# Extra exposure added on top of the weighted directive score per risk finding
_RISK_PENALTY: Dict[str, float] = {
    "critical": 2.5, "high": 1.2, "medium": 0.5, "low": 0.15, "info": 0.0,
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    if floor in ("none", "", None):
        return True
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

def downgrade(sev: str) -> str:
    r = max(0, _SEV_RANK.get(sev, 0) - 1)
    for k, v in _SEV_RANK.items():
        if v == r:
            return k
    return "info"

def mask_secret(v: str) -> str:
    v = str(v)
    if len(v) <= 4:
        return "*" * len(v)
    return v[:2] + "*" * min(8, len(v) - 2) + f"({len(v)} chars)"
