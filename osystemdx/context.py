

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, os
from .config import CONFIG
from .knowledge import NETWORK_DAEMON_HINTS, effective_caps, parse_exec, parse_listen
from .paths import norm_root
from .unit_model import Unit, _BOOL_F, _BOOL_T, parse_bool

# ═══════════════════════════════════════════════════════════════
# ANALYSIS CONTEXT & DERIVED FACTS
# ═══════════════════════════════════════════════════════════════

class Ctx:
    def __init__(self, root: str = "/", units: Optional[List[Unit]] = None,
                 check_owner: Optional[bool] = None) -> None:
        self.root = norm_root(root)
        self.units = units or []
        if check_owner is None:
            check_owner = bool(CONFIG.get("check_owner", True)) and self.root == "/" and \
                hasattr(os, "geteuid")
        self.check_owner = check_owner
        self.by_name: Dict[Tuple[str, str], Unit] = {}
        for u in self.units:
            self.by_name.setdefault((u.scope + ":" + u.owner, u.name), u)
        self.sockets_for: Dict[str, List[Unit]] = {}
        for u in self.units:
            if u.kind != "socket" or u.masked:
                continue
            svc = u.get("Service") or (u.name[:-7] + ".service")
            if u.flag("Accept"):
                stem = u.name[:-7]
                svc = u.get("Service") or (stem + "@.service")
            self.sockets_for.setdefault(u.scope + ":" + u.owner + ":" + svc, []).append(u)

    def sockets_of(self, u: Unit) -> List[Unit]:
        return self.sockets_for.get(u.scope + ":" + u.owner + ":" + u.name, [])

class Facts:
    """Pre-computed, implication-aware view of a service unit."""

    def __init__(self, u: Unit, ctx: Ctx) -> None:
        self.u = u
        user = (u.get("User") or "").strip()
        self.user = user
        self.dynamic = u.flag("DynamicUser")
        if u.scope == "user":
            self.root = False
        else:
            self.root = not self.dynamic and user in ("", "root", "0")
        self.private_devices = u.flag("PrivateDevices")
        self.private_network = u.flag("PrivateNetwork")
        self.private_users = u.flag("PrivateUsers")
        ps = (u.get("ProtectSystem") or "no").lower()
        if ps in _BOOL_T:
            ps = "yes"
        elif ps in _BOOL_F:
            ps = "no"
        ph = (u.get("ProtectHome") or "no").lower()
        if ph in _BOOL_T:
            ph = "yes"
        elif ph in _BOOL_F:
            ph = "no"
        if self.dynamic:
            if ps in ("no", "yes", "full"):
                ps = "strict"
            if ph == "no":
                ph = "read-only"
        self.protect_system = ps
        self.protect_home = ph
        self.private_tmp = u.flag("PrivateTmp") or self.dynamic
        self.remove_ipc = u.flag("RemoveIPC") or self.dynamic
        self.restrict_suid = u.flag("RestrictSUIDSGID") or self.dynamic
        implies_nnp = [k for k in (
            "SystemCallFilter", "SystemCallArchitectures", "RestrictAddressFamilies",
            "RestrictNamespaces", "MemoryDenyWriteExecute", "RestrictRealtime",
            "LockPersonality") if u.has(k) and (u.get(k) or "").lower() not in _BOOL_F]
        for k in ("PrivateDevices", "ProtectKernelTunables", "ProtectKernelModules",
                  "ProtectKernelLogs", "ProtectClock", "RestrictSUIDSGID", "DynamicUser"):
            if u.flag(k):
                implies_nnp.append(k)
        nnp = u.get("NoNewPrivileges")
        self.nnp_explicit = parse_bool(nnp)
        self.nnp_implied_by = implies_nnp
        self.nnp = bool(self.nnp_explicit) or (self.nnp_explicit is not False and bool(implies_nnp))
        self.caps = effective_caps(u.all("CapabilityBoundingSet"),
                                   ("Service", "CapabilityBoundingSet") in u.resets)
        self.ambient = effective_caps(u.all("AmbientCapabilities")) or set()
        self.execs: List[Tuple[str, Dict[str, Any]]] = []
        for key in ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload",
                    "ExecStop", "ExecStopPost", "ExecCondition"):
            for v in u.all(key):
                self.execs.append((key, parse_exec(v)))
        self.sockets = ctx.sockets_of(u)
        blob = " ".join(e["path"] for _, e in self.execs).lower() + " " + u.name.lower()
        afs = " ".join(u.all("RestrictAddressFamilies")).upper()
        wants = " ".join(u.all("After", "Unit") + u.all("Wants", "Unit") + u.all("Requires", "Unit"))
        self.network = bool(self.sockets) or any(h in blob for h in NETWORK_DAEMON_HINTS) \
            or "network-online.target" in wants or "nss-lookup.target" in wants \
            or ("AF_INET" in afs and not afs.startswith("~"))
        self.listen_all = any(parse_listen(v)["all"]
                              for s in self.sockets
                              for k in ("ListenStream", "ListenDatagram", "ListenSequentialPacket")
                              for v in s.all(k))
