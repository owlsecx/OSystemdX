

from __future__ import annotations
from .deps import Callable, Dict, List, Optional, Path, Set, Tuple, os
from .parser import parse_unit_text
from .paths import host_path, norm_root, read_text, resolve_in_root
from .search_paths import SYSTEM_UNIT_DIRS, UNIT_SUFFIXES, USER_GLOBAL_DIRS, user_unit_dirs
from .unit_model import Unit

# ═══════════════════════════════════════════════════════════════
# DISCOVERY & DROP-IN RESOLUTION
# ═══════════════════════════════════════════════════════════════

def _dedupe_dirs(root: str, dirs: List[str]) -> List[str]:
    """Drop directories that resolve to an already-listed one (/lib → /usr/lib)."""
    seen: Set[str] = set()
    out: List[str] = []
    for d in dirs:
        real = resolve_in_root(root, d)
        if real in seen:
            continue
        seen.add(real)
        if os.path.isdir(host_path(root, d)):
            out.append(d)
    return out

def _is_masked(root: str, ipath: str) -> bool:
    hp = host_path(root, ipath)
    if os.path.islink(hp):
        try:
            tgt = os.readlink(hp)
        except OSError:
            return False
        if tgt in ("/dev/null",):
            return True
    return False

def dropin_dir_names(name: str) -> List[str]:
    """Drop-in directory names applicable to a unit, least specific first."""
    stem, suffix = name.rsplit(".", 1)
    names: List[str] = [suffix + ".d"]              # type-level: service.d
    if "-" in stem:
        parts = stem.split("-")
        for i in range(1, len(parts)):
            names.append("-".join(parts[:i]) + "-." + suffix + ".d")
    if "@" in stem and not stem.endswith("@"):
        names.append(stem.split("@", 1)[0] + "@." + suffix + ".d")
    names.append(name + ".d")
    out: List[str] = []
    for n in names:
        if n not in out:
            out.append(n)
    return out

def collect_dropins(root: str, name: str, dirs: List[str]) -> List[str]:
    """Return applicable drop-in paths in application order.
    Same file name in a higher-precedence dir masks lower ones; the
    surviving files are applied sorted by file name (then specificity)."""
    chosen: Dict[str, Tuple[int, str]] = {}
    levels = dropin_dir_names(name)
    for lvl_idx, dn in enumerate(levels):
        for d in dirs:
            hd = host_path(root, d + "/" + dn)
            if not os.path.isdir(hd):
                continue
            try:
                files = sorted(os.listdir(hd))
            except OSError:
                continue
            for fn in files:
                if not fn.endswith(".conf"):
                    continue
                key = fn
                ip = d + "/" + dn + "/" + fn
                if key in chosen:
                    continue           # higher precedence already owns this name
                if _is_masked(root, ip):
                    chosen[key] = (lvl_idx, "")
                    continue
                chosen[key] = (lvl_idx, ip)
    ordered = sorted(chosen.items(), key=lambda kv: (kv[0], kv[1][0]))
    return [v[1] for _, v in ordered if v[1]]

def _list_unit_files(root: str, d: str) -> List[str]:
    hd = host_path(root, d)
    try:
        names = sorted(os.listdir(hd))
    except OSError:
        return []
    out = []
    for n in names:
        if not n.endswith(UNIT_SUFFIXES):
            continue
        hp = os.path.join(hd, n)
        if os.path.isdir(hp) and not os.path.islink(hp):
            continue
        out.append(n)
    return out

def load_unit(root: str, name: str, ipath: str, scope: str, dirs: List[str],
              owner: str = "", source_dir: str = "") -> Unit:
    kind = "service" if name.endswith(".service") else "socket"
    u = Unit(name, kind, scope, ipath, owner, source_dir)
    if _is_masked(root, ipath):
        u.masked = True
        return u
    text = read_text(host_path(root, resolve_in_root(root, ipath)))
    if text is None:
        u.parse_errors.append(f"cannot read {ipath}")
        return u
    u.apply(parse_unit_text(text, ipath), ipath, True)
    for dp in collect_dropins(root, name, dirs):
        t = read_text(host_path(root, resolve_in_root(root, dp)))
        if t is None:
            u.parse_errors.append(f"cannot read drop-in {dp}")
            continue
        u.dropins.append(dp)
        u.apply(parse_unit_text(t, dp), dp, False)
    return u

def discover(root: str, include_user: bool = True,
             progress: Optional[Callable[[int, int, str], None]] = None) -> List[Unit]:
    """Find every .service/.socket unit in root, resolving precedence."""
    root = norm_root(root)
    units: List[Unit] = []
    plans: List[Tuple[str, List[str], str]] = [("system", _dedupe_dirs(root, SYSTEM_UNIT_DIRS), "")]
    if include_user:
        for owner, d in user_unit_dirs(root):
            ds = _dedupe_dirs(root, [d] + USER_GLOBAL_DIRS)
            if ds and ds[0] == d:
                plans.append(("user", ds, owner))
        g = _dedupe_dirs(root, USER_GLOBAL_DIRS)
        if g:
            plans.append(("user", g, ""))
    jobs: List[Tuple[str, str, str, List[str], str, str]] = []
    alias_map: Dict[Tuple[str, str, str], List[str]] = {}
    for scope, dirs, owner in plans:
        seen: Dict[str, str] = {}
        scan_dirs = dirs if not (scope == "user" and owner) else dirs[:1]
        for d in scan_dirs:
            for n in _list_unit_files(root, d):
                if n in seen:
                    continue
                ip = d + "/" + n
                seen[n] = ip
        # resolve aliases: a symlink whose target name differs from its own name
        alias_of: Dict[str, str] = {}
        for n, ip in seen.items():
            hp = host_path(root, ip)
            if os.path.islink(hp) and not _is_masked(root, ip):
                tgt = os.path.basename(resolve_in_root(root, ip))
                if tgt != n and tgt.endswith(UNIT_SUFFIXES) and tgt in seen:
                    alias_of[n] = tgt
        for n, ip in seen.items():
            if n in alias_of:
                continue
            jobs.append((scope, n, ip, dirs, owner, os.path.dirname(ip)))
        for a, t in alias_of.items():
            alias_map[(scope, owner, t)] = alias_map.get((scope, owner, t), []) + [a]
    total = len(jobs)
    for i, (scope, n, ip, dirs, owner, sd) in enumerate(jobs, 1):
        if progress:
            progress(i, total, n)
        u = load_unit(root, n, ip, scope, dirs, owner, sd)
        u.aliases = alias_map.get((scope, owner, n), [])
        units.append(u)
    return units

def load_single_file(path: str) -> Unit:
    """Analyse a standalone unit file plus sibling <file>.d/*.conf drop-ins."""
    p = Path(path).expanduser().resolve()
    name = p.name
    if not name.endswith(UNIT_SUFFIXES):
        name = name + ".service"
    d = str(p.parent)
    return load_unit("/", name if name == p.name else p.name, str(p), "system", [d], "", d) \
        if p.name.endswith(UNIT_SUFFIXES) else _load_renamed(p, name)

def _load_renamed(p: Path, name: str) -> Unit:
    u = Unit(name, "service", "system", str(p), "", str(p.parent))
    text = read_text(str(p))
    if text is None:
        u.parse_errors.append(f"cannot read {p}")
        return u
    u.apply(parse_unit_text(text, str(p)), str(p), True)
    dd = Path(str(p) + ".d")
    if dd.is_dir():
        for f in sorted(dd.glob("*.conf")):
            t = read_text(str(f))
            if t is not None:
                u.dropins.append(str(f))
                u.apply(parse_unit_text(t, str(f)), str(f), False)
    return u
