

from __future__ import annotations
from .deps import Optional, Tuple, re
from .context import Ctx, Facts
from .knowledge import parse_listen, parse_umask
from .registry import NA, PASS, rule
from .risk_checks import _fail
from .unit_model import Unit

# ═══════════════════════════════════════════════════════════════
# SOCKET CHECKS
# ═══════════════════════════════════════════════════════════════

_LISTEN_KEYS = ("ListenStream", "ListenDatagram", "ListenSequentialPacket")

@rule("SDX-201", "Socket listens on all interfaces", "medium", 0, "exposure",
      "ListenStream=", "CWE-1327", "T1190", "CIS v8 4.4",
      "A port-only or 0.0.0.0 / [::] listener is reachable from every network the host is on. "
      "Bind to 127.0.0.1 / a specific address or use BindToDevice=.",
      safe="# ListenStream=127.0.0.1:<port>", aggressive="BindToDevice=lo",
      kinds=("socket",), scored=False)
def _r_sock_all(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    hits = []
    for k in _LISTEN_KEYS:
        for v in u.all(k):
            p = parse_listen(v)
            if p["all"]:
                hits.append(f"{k}={v}")
    if hits and not u.get("BindToDevice"):
        return _fail(", ".join(hits[:4]), u.where("ListenStream") or u.where("ListenDatagram"))
    return (PASS, "listeners scoped", "")

@rule("SDX-202", "Unix socket world-writable (SocketMode)", "medium", 0, "exposure",
      "SocketMode=", "CWE-276", "T1559", "CIS v8 3.3",
      "SocketMode=0666/0777 lets every local user talk to the service — dangerous when the "
      "backing service runs as root.",
      safe="SocketMode=0660", aggressive="SocketMode=0600", kinds=("socket",), scored=False)
def _r_sock_mode(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    unix = [v for k in _LISTEN_KEYS for v in u.all(k) if parse_listen(v)["type"] == "unix"]
    if not unix:
        return (NA, "no unix listeners", "")
    m = parse_umask(u.get("SocketMode"))
    if m is not None and m & 0o002:
        return _fail(f"SocketMode={oct(m)[2:].zfill(4)} on {unix[0]}", u.where("SocketMode"))
    return (PASS, "socket mode restricted" if m is not None else "default mode (0666) — review", "")

@rule("SDX-203", "Accept=yes without connection limits", "low", 0, "availability",
      "MaxConnections=", "CWE-770", "T1499.002", "CIS v8 4.1",
      "Per-connection service instances without MaxConnections/MaxConnectionsPerSource "
      "allow trivial fork-bomb style DoS.",
      safe="MaxConnections=64\nMaxConnectionsPerSource=8", aggressive="MaxConnections=32\nMaxConnectionsPerSource=4",
      kinds=("socket",), scored=False)
def _r_sock_accept(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if u.flag("Accept") and not (u.get("MaxConnections") or u.get("MaxConnectionsPerSource")):
        return _fail("Accept=yes, default MaxConnections=64 and no per-source limit", u.where("Accept"))
    return (PASS, "connection limits OK", "")

@rule("SDX-204", "Unix socket in world-writable directory", "high", 0, "exposure",
      "ListenStream=", "CWE-379", "T1574", "CIS v8 3.3",
      "Socket paths in /tmp or /var/tmp can be pre-created or raced by any local user.",
      safe="# Move the socket under /run/<service>/", aggressive="# Move the socket under /run/<service>/",
      kinds=("socket",), scored=False)
def _r_sock_tmp(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    hits = [v for k in _LISTEN_KEYS for v in u.all(k)
            if parse_listen(v)["type"] == "unix" and re.match(r"^/(tmp|var/tmp|dev/shm)/", v)]
    if hits:
        return _fail(", ".join(hits), u.where("ListenStream"))
    return (PASS, "socket paths safe", "")

@rule("SDX-205", "Socket activates unconstrained root service", "medium", 0, "exposure",
      "Service=", "CWE-250", "T1190", "CIS v8 12.2",
      "The socket activates a service that runs as root without a capability bounding set, "
      "so every accepted connection is handled by an unconstrained root process.",
      safe="# Harden the backing service (see its override)", aggressive="",
      kinds=("socket",), scored=False, scope="system")
def _r_sock_backing(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    svc_name = u.get("Service") or (u.name[:-7] + ("@.service" if u.flag("Accept") else ".service"))
    svc = ctx.by_name.get((u.scope + ":" + u.owner, svc_name))
    if svc is None or svc.masked:
        return (NA, "backing service not found", "")
    sf = Facts(svc, ctx)
    if sf.root and sf.caps is None:
        return _fail(f"{svc_name} runs as root with full capabilities", "")
    return (PASS, f"{svc_name} constrained", "")
