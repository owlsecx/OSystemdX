

from __future__ import annotations
from .deps import List, Tuple, os
from .paths import host_path

# ═══════════════════════════════════════════════════════════════
# SYSTEMD SEARCH PATHS (highest precedence first)
# ═══════════════════════════════════════════════════════════════

SYSTEM_UNIT_DIRS: List[str] = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
]

USER_GLOBAL_DIRS: List[str] = [
    "/etc/systemd/user",
    "/run/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
    "/lib/systemd/user",
]

UNIT_SUFFIXES: Tuple[str, ...] = (".service", ".socket")

def user_unit_dirs(root: str) -> List[Tuple[str, str]]:
    """Return (owner-label, dir) for per-user unit directories inside root."""
    out: List[Tuple[str, str]] = []
    homes: List[Tuple[str, str]] = []
    hroot = host_path(root, "/root")
    if os.path.isdir(hroot):
        homes.append(("root", "/root"))
    hhome = host_path(root, "/home")
    try:
        for n in sorted(os.listdir(hhome)):
            if os.path.isdir(os.path.join(hhome, n)):
                homes.append((n, "/home/" + n))
    except OSError:
        pass
    for owner, h in homes:
        for sub in (".config/systemd/user", ".local/share/systemd/user"):
            out.append((owner, h + "/" + sub))
    return out
