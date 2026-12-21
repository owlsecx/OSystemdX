

from __future__ import annotations
from .deps import Dict, List, Optional, Set, Tuple, shlex
from .parser import expand_specifiers

# ═══════════════════════════════════════════════════════════════
# UNIT MODEL
# ═══════════════════════════════════════════════════════════════

class Unit:
    """A unit file merged with all applicable drop-ins."""

    def __init__(self, name: str, kind: str, scope: str, path: str,
                 owner: str = "", source_dir: str = "") -> None:
        self.name = name
        self.kind = kind                # service | socket
        self.scope = scope              # system | user
        self.owner = owner              # user unit owner label
        self.path = path                # in-image path of the main file
        self.source_dir = source_dir
        self.dropins: List[str] = []
        self.masked = False
        self.aliases: List[str] = []
        self.sections: Dict[str, Dict[str, List[str]]] = {}
        self.base: Dict[str, Dict[str, List[str]]] = {}
        self.origin: Dict[Tuple[str, str], str] = {}
        self.lines: Dict[Tuple[str, str], int] = {}
        self.parse_errors: List[str] = []
        self.resets: Set[Tuple[str, str]] = set()
        base = name.rsplit(".", 1)[0]
        self.template = base.endswith("@")
        self.instance = base.split("@", 1)[1] if "@" in base and not self.template else ""

    # -- merging ---------------------------------------------------
    def apply(self, entries: List[Tuple[str, str, str, int]], origin: str, is_base: bool) -> None:
        home = "/root" if self.scope == "system" else ("/home/" + self.owner if self.owner and self.owner != "root" else "/root")
        for sec, k, v, ln in entries:
            v = expand_specifiers(v, self.name, home)
            for target in ([self.sections, self.base] if is_base else [self.sections]):
                d = target.setdefault(sec, {})
                lst = d.setdefault(k, [])
                if v == "":
                    lst.clear()
                    self.resets.add((sec, k))
                else:
                    lst.append(v)
            self.origin[(sec, k)] = origin
            self.lines[(sec, k)] = ln

    # -- accessors -------------------------------------------------
    @property
    def main_section(self) -> str:
        return "Service" if self.kind == "service" else "Socket"

    def all(self, key: str, sec: Optional[str] = None) -> List[str]:
        return list(self.sections.get(sec or self.main_section, {}).get(key, []))

    def get(self, key: str, sec: Optional[str] = None, default: Optional[str] = None) -> Optional[str]:
        lst = self.sections.get(sec or self.main_section, {}).get(key)
        if not lst:
            return default
        return lst[-1]

    def base_get(self, key: str, sec: Optional[str] = None) -> Optional[str]:
        lst = self.base.get(sec or self.main_section, {}).get(key)
        if not lst:
            return None
        return lst[-1]

    def has(self, key: str, sec: Optional[str] = None) -> bool:
        return bool(self.sections.get(sec or self.main_section, {}).get(key))

    def flag(self, key: str, default: bool = False, sec: Optional[str] = None) -> bool:
        v = self.get(key, sec)
        if v is None:
            return default
        b = parse_bool(v)
        return default if b is None else b

    def words(self, key: str, sec: Optional[str] = None) -> List[str]:
        out: List[str] = []
        for v in self.all(key, sec):
            out.extend(split_words(v))
        return out

    def where(self, key: str, sec: Optional[str] = None) -> str:
        o = self.origin.get((sec or self.main_section, key))
        if not o:
            return ""
        ln = self.lines.get((sec or self.main_section, key))
        return f"{o}:{ln}" if ln else o

    def display(self) -> str:
        if self.scope == "user":
            return f"{self.name} (user:{self.owner or 'global'})"
        return self.name

_BOOL_T = {"1", "yes", "y", "true", "t", "on"}
_BOOL_F = {"0", "no", "n", "false", "f", "off"}

def parse_bool(v: Optional[str]) -> Optional[bool]:
    if v is None:
        return None
    s = v.strip().lower()
    if s in _BOOL_T:
        return True
    if s in _BOOL_F:
        return False
    return None

def split_words(v: str) -> List[str]:
    try:
        return shlex.split(v, comments=False, posix=True)
    except ValueError:
        return v.split()
