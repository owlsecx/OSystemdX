

from __future__ import annotations
from .deps import List, Optional, Set, Tuple, os, stat

# ═══════════════════════════════════════════════════════════════
# ROOT-AWARE FILESYSTEM HELPERS (read-only)
# ═══════════════════════════════════════════════════════════════

def norm_root(root: str) -> str:
    r = os.path.abspath(os.path.expanduser(root or "/"))
    return r

def host_path(root: str, path: str) -> str:
    """Map an absolute in-image path to the host path under root."""
    if root in ("/", ""):
        return path if path.startswith("/") else "/" + path
    return os.path.join(root, path.lstrip("/"))

def image_path(root: str, hpath: str) -> str:
    """Inverse of host_path: host path → in-image absolute path."""
    if root in ("/", ""):
        return hpath
    rel = os.path.relpath(hpath, root)
    if rel.startswith(".."):
        return hpath
    return "/" + ("" if rel == "." else rel)

def resolve_in_root(root: str, path: str, max_hops: int = 40) -> str:
    """Resolve symlinks of an in-image path without escaping root.
    Returns the in-image absolute path of the final target."""
    if root in ("/", ""):
        try:
            return os.path.realpath(path)
        except OSError:
            return path
    parts = [p for p in path.split("/") if p]
    resolved: List[str] = []
    hops = 0
    while parts:
        comp = parts.pop(0)
        if comp == ".":
            continue
        if comp == "..":
            if resolved:
                resolved.pop()
            continue
        cand = host_path(root, "/" + "/".join(resolved + [comp]))
        if os.path.islink(cand) and hops < max_hops:
            hops += 1
            try:
                tgt = os.readlink(cand)
            except OSError:
                resolved.append(comp)
                continue
            if tgt.startswith("/"):
                resolved = []
            parts = [p for p in tgt.split("/") if p] + parts
            continue
        resolved.append(comp)
    return "/" + "/".join(resolved)

def safe_stat(hpath: str) -> Optional[os.stat_result]:
    try:
        return os.stat(hpath)
    except OSError:
        return None

def safe_lstat(hpath: str) -> Optional[os.stat_result]:
    try:
        return os.lstat(hpath)
    except OSError:
        return None

def read_text(hpath: str, limit: int = 2_000_000) -> Optional[str]:
    try:
        with open(hpath, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None

def mode_str(m: int) -> str:
    return oct(stat.S_IMODE(m))[2:].zfill(4)

def path_write_issues(root: str, ipath: str, check_owner: bool) -> List[Tuple[str, str]]:
    """Inspect a file and all of its parents for unsafe write permissions.
    Returns a list of (kind, description) where kind is 'world' or 'nonroot'."""
    issues: List[Tuple[str, str]] = []
    real = resolve_in_root(root, ipath)
    cur = real
    seen: Set[str] = set()
    while True:
        if cur in seen:
            break
        seen.add(cur)
        st = safe_stat(host_path(root, cur))
        if st is not None:
            m = st.st_mode
            is_dir = stat.S_ISDIR(m)
            sticky = bool(m & stat.S_ISVTX)
            if m & stat.S_IWOTH and not (is_dir and sticky):
                issues.append(("world", f"{cur} is world-writable (mode {mode_str(m)})"))
            elif m & stat.S_IWGRP and st.st_gid != 0 and not (is_dir and sticky):
                issues.append(("group", f"{cur} is group-writable by gid {st.st_gid} (mode {mode_str(m)})"))
            if check_owner and st.st_uid != 0:
                issues.append(("nonroot", f"{cur} is owned by uid {st.st_uid} (not root)"))
        if cur == "/":
            break
        cur = os.path.dirname(cur) or "/"
    return issues
