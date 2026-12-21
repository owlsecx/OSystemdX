

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, os, re
from .constants import __version__
from .context import Ctx, Facts
from .knowledge import parse_listen
from .parser import parse_unit_text
from .registry import RULES
from .socket_checks import _LISTEN_KEYS
from .unit_model import Unit

# ═══════════════════════════════════════════════════════════════
# HARDENED OVERRIDE GENERATOR
# ═══════════════════════════════════════════════════════════════

_SAFE_BASELINE: List[Tuple[str, str]] = [
    ("SDX-002", "NoNewPrivileges=yes"),
    ("SDX-005", "PrivateTmp=yes"),
    ("SDX-003", "ProtectSystem=full"),
    ("SDX-004", "ProtectHome=read-only"),
    ("SDX-009", "ProtectKernelTunables=yes"),
    ("SDX-010", "ProtectKernelModules=yes"),
    ("SDX-011", "ProtectKernelLogs=yes"),
    ("SDX-012", "ProtectControlGroups=yes"),
    ("SDX-013", "ProtectClock=yes"),
    ("SDX-014", "ProtectHostname=yes"),
    ("SDX-015", "ProtectProc=invisible"),
    ("SDX-017", "RestrictNamespaces=yes"),
    ("SDX-018", "RestrictRealtime=yes"),
    ("SDX-019", "RestrictSUIDSGID=yes"),
    ("SDX-020", "LockPersonality=yes"),
    ("SDX-024", "SystemCallArchitectures=native"),
    ("SDX-029", "KeyringMode=private"),
    ("SDX-028", "UMask=0027"),
]

_JIT_HINTS = ("java", "node", "nodejs", "luajit", "php-fpm", "php", "pypy", "dotnet", "mono",
              "chromium", "firefox", "qemu", "gjs", "electron")

def _needs_low_ports(u: Unit, ctx: Ctx) -> bool:
    for s in ctx.sockets_of(u):
        for k in _LISTEN_KEYS:
            for v in s.all(k):
                p = parse_listen(v)
                if p["port"] is not None and p["port"] < 1024:
                    return False  # socket activation: systemd binds it for us
    blob = " ".join(u.all("ExecStart"))
    return bool(re.search(r"(?::|port[= ])(\d{1,3})\b", blob)) or any(
        h in blob for h in ("nginx", "httpd", "apache", "named", "sshd", "postfix", "dnsmasq", "haproxy"))

def generate_override(u: Unit, rep: Dict[str, Any], ctx: Ctx, profile: str = "safe") -> str:
    """Build a ready-to-drop override.conf containing only missing hardening."""
    profile = "aggressive" if profile.lower().startswith("a") else "safe"
    failed = {f["rule"]: f for f in rep["findings"]}
    facts = Facts(u, ctx) if u.kind == "service" else None
    unit_lines: List[str] = []
    svc: List[Tuple[str, str]] = []   # (line, comment)
    notes: List[str] = []
    jit = facts is not None and any(h in os.path.basename(e["path"]).lower() for _, e in facts.execs for h in _JIT_HINTS)

    def add(line: str, why: str = "") -> None:
        for l in line.split("\n"):
            if l and all(l != x[0] for x in svc):
                svc.append((l, why))

    for rid, line in _SAFE_BASELINE:
        if rid in failed:
            if profile == "aggressive":
                agg = RULES[rid]["aggressive"]
                add(agg or line, RULES[rid]["title"])
            else:
                add(line, RULES[rid]["title"])
    if "SDX-001" in failed:
        if profile == "aggressive":
            add("DynamicUser=yes", "run as an ephemeral unprivileged user")
            sd = re.sub(r"[^A-Za-z0-9_.-]", "", u.name.rsplit(".", 1)[0].replace("@", ""))
            add(f"StateDirectory={sd}", "writable /var/lib/<name> for DynamicUser")
            notes.append("DynamicUser=yes: verify file ownership; state moves to /var/lib/private/.")
        else:
            notes.append("Service runs as root: create a dedicated account and set User=/Group=.")
    if "SDX-025" in failed:
        if profile == "aggressive":
            keep = []
            if facts and facts.root and _needs_low_ports(u, ctx):
                keep.append("CAP_NET_BIND_SERVICE")
            add("CapabilityBoundingSet=" + " ".join(keep), "drop every capability not explicitly needed")
            notes.append("CapabilityBoundingSet narrowed: add back only what the daemon needs (e.g. CAP_SETUID for privilege-dropping daemons).")
        else:
            add(RULES["SDX-025"]["safe"], "remove the most dangerous capabilities")
    if "SDX-023" in failed or "SDX-121" in failed:
        add(RULES["SDX-023"]["aggressive"] if profile == "aggressive" else RULES["SDX-023"]["safe"],
            "seccomp filter")
    if profile == "aggressive":
        for rid in ("SDX-006", "SDX-016", "SDX-026", "SDX-030", "SDX-031"):
            if rid in failed:
                add(RULES[rid]["aggressive"], RULES[rid]["title"])
        if "SDX-008" in failed and not (facts and facts.root and "SDX-001" not in failed):
            add("PrivateUsers=yes", RULES["SDX-008"]["title"])
        if "SDX-021" in failed:
            if jit:
                notes.append("MemoryDenyWriteExecute skipped: JIT runtime detected.")
            else:
                add("MemoryDenyWriteExecute=yes", RULES["SDX-021"]["title"])
        if "SDX-022" in failed:
            if facts and facts.network:
                add("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "network service families only")
            else:
                add("RestrictAddressFamilies=AF_UNIX", "no network need detected")
        if "SDX-007" in failed and facts and not facts.network:
            add("PrivateNetwork=yes", "no network need detected")
        if "SDX-027" in failed:
            if facts and facts.network:
                notes.append("IPAddressDeny=any not applied (network-facing); consider IPAddressAllow= for known peers.")
            else:
                add("IPAddressDeny=any", "no network need detected")
    else:
        if "SDX-006" in failed and not (facts and facts.network and facts.root):
            add("PrivateDevices=yes", RULES["SDX-006"]["title"])
    if "SDX-119" in failed:
        add("NotifyAccess=main", RULES["SDX-119"]["title"])
    if "SDX-112" in failed:
        unit_lines += ["StartLimitIntervalSec=300", "StartLimitBurst=" + ("3" if profile == "aggressive" else "5")]
        add("RestartSec=" + ("10s" if profile == "aggressive" else "5s"), "back-off between restarts")
    if "SDX-115" in failed:
        notes.append("ReadWritePaths is overly broad — replace it manually; drop-ins cannot remove single entries without a reset ('ReadWritePaths=').")
        if profile == "aggressive":
            add("ReadWritePaths=", "reset overly broad ReadWritePaths (re-add specific paths below)")
    for rid in ("SDX-101", "SDX-103", "SDX-104", "SDX-105", "SDX-106", "SDX-107", "SDX-111", "SDX-113", "SDX-116", "SDX-117"):
        if rid in failed:
            notes.append(f"{rid} {RULES[rid]['title']}: {RULES[rid]['safe'].lstrip('# ')}")
    hdr = [
        f"# OSystemdX {__version__} — hardened drop-in ({profile} profile)",
        f"# Unit    : {u.name}   (current exposure {rep['score']:.1f} {rep['label']})",
        f"# Install : /etc/systemd/system/{u.name}.d/override.conf",
        "#           then: systemctl daemon-reload && systemctl restart " + u.name,
        "# Verify  : systemd-analyze security " + u.name,
        "# Generated read-only from unit analysis; test before production use.",
    ]
    for n in notes:
        hdr.append("# NOTE: " + n)
    out = list(hdr)
    if unit_lines:
        out += ["", "[Unit]"] + unit_lines
    out += ["", "[Service]" if u.kind == "service" else "[Socket]"]
    if not svc:
        out.append("# Nothing to add — all directives covered by this profile are already set.")
    for line, why in svc:
        if why:
            out.append(f"# {why}")
        out.append(line)
    return "\n".join(out) + "\n"

def apply_override_text(u: Unit, text: str, label: str = "override.conf") -> None:
    u.dropins.append(label)
    u.apply(parse_unit_text(text, label), label, False)
