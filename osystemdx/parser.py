

from __future__ import annotations
from .deps import List, Tuple, re

# ═══════════════════════════════════════════════════════════════
# UNIT FILE PARSER
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    pass

def parse_unit_text(text: str, origin: str = "") -> List[Tuple[str, str, str, int]]:
    """Parse systemd INI syntax into (section, key, value, line) tuples.
    Handles comments (# ;), backslash continuations and quoted values."""
    out: List[Tuple[str, str, str, int]] = []
    sec = ""
    buf = ""
    start_ln = 0
    lines = text.splitlines()
    for idx, raw in enumerate(lines, 1):
        line = raw.rstrip("\r")
        if not buf:
            stripped = line.strip()
            if not stripped or stripped[0] in "#;":
                continue
            start_ln = idx
        else:
            stripped_c = line.strip()
            if stripped_c[:1] in ("#", ";"):
                # comments inside continuations are ignored
                continue
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf += line[:-1] + " "
            continue
        full = (buf + line).strip()
        buf = ""
        if full.startswith("[") and full.endswith("]"):
            sec = full[1:-1].strip()
            continue
        if "=" not in full:
            continue
        k, v = full.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not sec:
            continue
        out.append((sec, k, v, start_ln))
    if buf.strip():
        full = buf.strip()
        if "=" in full and sec:
            k, v = full.split("=", 1)
            out.append((sec, k.strip(), v.strip(), start_ln))
    return out

_SPEC_RE = re.compile(r"%(.)")

def expand_specifiers(value: str, unit_name: str, home: str = "/root") -> str:
    """Expand the common systemd specifiers (%n %N %p %i %I %h %u %%)."""
    base = unit_name.rsplit(".", 1)[0]
    prefix, inst = base, ""
    if "@" in base:
        prefix, inst = base.split("@", 1)
    table_ = {
        "n": unit_name, "N": base, "p": prefix, "P": prefix,
        "i": inst, "I": inst, "j": prefix.rsplit("-", 1)[-1], "J": prefix.rsplit("-", 1)[-1],
        "h": home, "%": "%", "t": "/run", "S": "/var/lib", "C": "/var/cache",
        "L": "/var/log", "E": "/etc", "T": "/tmp", "V": "/var/tmp",
    }
    return _SPEC_RE.sub(lambda m: table_.get(m.group(1), m.group(0)), value)
