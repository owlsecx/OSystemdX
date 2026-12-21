

from __future__ import annotations
from .deps import Callable, List, Optional, Set, Tuple, os, re, stat
from .context import Ctx, Facts
from .finding_model import _SEV_RANK, mask_secret
from .knowledge import DANGEROUS_CAPS, PRIVILEGED_GROUPS, SECRET_ARG_RE, SECRET_KEY_RE, SECRET_VALUE_RES, SECURITY_PREREQ_RE, SENSITIVE_BIND_PATHS, SENSITIVE_RW_PATHS, SHELLS, _PLACEHOLDER_RE, effective_caps, env_pairs
from .paths import host_path, mode_str, path_write_issues, read_text, resolve_in_root, safe_stat
from .registry import FAIL, NA, PASS, rule
from .unit_model import Unit, _BOOL_F, parse_bool

# ═══════════════════════════════════════════════════════════════
# RISK CHECKS (penalty-based, not weighted directives)
# ═══════════════════════════════════════════════════════════════

def _fail(detail: str, evidence: str = "") -> Tuple[str, str, str]:
    return (FAIL, detail, evidence)

@rule("SDX-101", "Secrets in Environment=", "high", 0, "secrets",
      "Environment=", "CWE-798", "T1552.001", "CIS v8 3.11",
      "Values in Environment= are world-readable via 'systemctl show' and the unit file, "
      "and are inherited by every child process. Use LoadCredential=/SetCredentialEncrypted=.",
      safe="# Move secrets to LoadCredential=<name>:/etc/credstore/<file>",
      aggressive="# Move secrets to LoadCredentialEncrypted=<name>:/etc/credstore.encrypted/<file>",
      kinds=("service", "socket"), scored=False)
def _r_env(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    hits: List[str] = []
    for k, v in env_pairs(u.all("Environment")):
        if not v or _PLACEHOLDER_RE.match(v):
            continue
        if SECRET_KEY_RE.search(k):
            hits.append(f"{k}={mask_secret(v)}")
            continue
        for label, rx in SECRET_VALUE_RES:
            if rx.search(v):
                hits.append(f"{k}=<{label}> {mask_secret(v)}")
                break
    if hits:
        return _fail(f"{len(hits)} secret-like variable(s): " + ", ".join(hits[:4]), u.where("Environment"))
    return (PASS, "no secret-like values", "")

@rule("SDX-102", "Insecure EnvironmentFile permissions", "medium", 0, "secrets",
      "EnvironmentFile=", "CWE-732", "T1552.001", "CIS v8 3.3",
      "An EnvironmentFile readable by others leaks the secrets it contains; one writable by "
      "non-root lets an attacker inject LD_PRELOAD or other variables into a root service.",
      safe="# chmod 0600 <EnvironmentFile>; chown root:root <EnvironmentFile>",
      aggressive="# Replace EnvironmentFile= with LoadCredential=", scored=False)
def _r_envf(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    issues: List[str] = []
    for v in u.all("EnvironmentFile"):
        p = v.lstrip("-")
        if not p.startswith("/"):
            continue
        hp = host_path(ctx.root, resolve_in_root(ctx.root, p))
        st = safe_stat(hp)
        if st is None:
            continue
        txt = read_text(hp, 200_000) or ""
        has_secret = any(SECRET_KEY_RE.search(ln.split("=", 1)[0]) for ln in txt.splitlines() if "=" in ln and not ln.lstrip().startswith("#"))
        if st.st_mode & stat.S_IWOTH:
            issues.append(f"{p} world-writable ({mode_str(st.st_mode)})")
        elif st.st_mode & stat.S_IROTH and has_secret:
            issues.append(f"{p} world-readable and contains secret keys ({mode_str(st.st_mode)})")
        if ctx.check_owner and st.st_uid != 0:
            issues.append(f"{p} owned by uid {st.st_uid}")
    if issues:
        return _fail("; ".join(issues[:3]), u.where("EnvironmentFile"))
    return (PASS, "EnvironmentFile permissions OK or none", "")

@rule("SDX-103", "Secrets passed on the command line", "high", 0, "secrets",
      "ExecStart=", "CWE-214", "T1552", "CIS v8 3.11",
      "Command-line arguments are visible to every local user through /proc/<pid>/cmdline and ps.",
      safe="# Pass the secret via LoadCredential= / a 0600 config file instead of argv",
      aggressive="ProtectProc=invisible", scored=False)
def _r_args(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    hits = []
    for key, e in f.execs:
        line = " ".join(e["argv"][1:])
        for m in SECRET_ARG_RE.finditer(" " + line):
            val = m.group(2)
            if _PLACEHOLDER_RE.match(val):
                continue
            flag = m.group(1).split("=")[0].split()[0]
            hits.append(f"{key}: {flag} {mask_secret(val)}")
        for label, rx in SECRET_VALUE_RES:
            if rx.search(line):
                hits.append(f"{key}: <{label}>")
                break
    if hits:
        return _fail("; ".join(hits[:3]), u.where("ExecStart"))
    return (PASS, "no secret-like arguments", "")

@rule("SDX-104", "Executable path world/group-writable", "critical", 0, "exec",
      "ExecStart=", "CWE-732", "T1574.010", "CIS v8 4.1",
      "If any user can modify the binary (or a parent directory), they can replace the code "
      "the service runs — usually as root on the next start.",
      safe="# chmod o-w,g-w <binary and parent dirs>; chown root:root",
      aggressive="# Move the binary to /usr/local/sbin owned by root, mode 0755", scored=False)
def _r_exec_ww(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    hits: List[str] = []
    seen: Set[str] = set()
    for key, e in f.execs:
        p = e["path"]
        if not p.startswith("/") or p in seen:
            continue
        seen.add(p)
        for kind, desc in path_write_issues(ctx.root, p, False):
            if kind in ("world", "group"):
                hits.append(f"{key}: {desc}")
    if hits:
        return _fail("; ".join(hits[:3]), u.where("ExecStart"))
    return (PASS, "executables not world-writable", "")

@rule("SDX-105", "Executable writable/owned by non-root", "high", 0, "exec",
      "ExecStart=", "CWE-269", "T1574.010", "CIS v8 4.1",
      "A binary or parent directory owned by an unprivileged account lets that account "
      "escalate to the service's identity.",
      safe="# chown root:root <binary> and its parent directories",
      aggressive="# chown root:root <binary> and its parent directories", scored=False)
def _r_exec_nr(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    if not ctx.check_owner:
        return (NA, "owner check disabled for offline roots", "")
    if not f.root and f.user:
        target = f.user
    else:
        target = "root"
    hits: List[str] = []
    for key, e in f.execs:
        p = e["path"]
        if not p.startswith("/"):
            continue
        for kind, desc in path_write_issues(ctx.root, p, True):
            if kind == "nonroot":
                hits.append(f"{key}: {desc}")
    if hits:
        return _fail(f"service runs as {target}; " + "; ".join(hits[:3]), u.where("ExecStart"))
    return (PASS, "executables owned by root", "")

@rule("SDX-106", "Executable in user-writable location", "high", 0, "exec",
      "ExecStart=", "CWE-426", "T1574", "CIS v8 2.5",
      "Binaries in /tmp, /var/tmp, /dev/shm or home directories are trivially replaceable.",
      safe="# Install the binary under /usr/local/bin and update ExecStart=",
      aggressive="# Install the binary under /usr/local/bin and update ExecStart=", scored=False)
def _r_exec_tmp(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    hits = []
    for key, e in f.execs:
        p = e["path"]
        if re.match(r"^/(tmp|var/tmp|dev/shm|home/[^/]+|root|run/user/\d+)(/|$)", p):
            if u.scope == "user" and p.startswith("/home/"):
                continue
            hits.append(f"{key}={p}")
    if hits:
        return _fail(", ".join(hits[:3]), u.where("ExecStart"))
    return (PASS, "no executables in user-writable locations", "")

@rule("SDX-107", "Relative executable path", "medium", 0, "exec",
      "ExecStart=", "CWE-426", "T1574.007", "CIS v8 2.5",
      "A bare command name is resolved via the manager's PATH. Use absolute paths so a "
      "planted binary earlier in PATH cannot hijack the service.",
      safe="# Use an absolute path in ExecStart=", aggressive="", scored=False)
def _r_exec_rel(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    hits = [f"{k}={e['path']}" for k, e in f.execs if e["path"] and not e["path"].startswith("/")
            and not e["path"].startswith("%")]
    if hits:
        return _fail(", ".join(hits[:3]), u.where("ExecStart"))
    return (PASS, "all paths absolute", "")

@rule("SDX-108", "Executable missing", "info", 0, "exec",
      "ExecStart=", "CWE-1104", "T1543.002", "CIS v8 2.1",
      "The referenced binary does not exist in the analysed root. A stale unit is a hijack "
      "target if an attacker can create that path.",
      safe="# Remove or disable the stale unit", aggressive="", scored=False)
def _r_exec_miss(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    miss = []
    for k, e in f.execs:
        p = e["path"]
        if p.startswith("/") and not e["ignore"]:
            if not os.path.exists(host_path(ctx.root, resolve_in_root(ctx.root, p))):
                miss.append(p)
    if miss:
        return _fail("missing: " + ", ".join(sorted(set(miss))[:3]), u.where("ExecStart"))
    return (PASS, "all binaries present", "")

@rule("SDX-109", "Privilege-escalating exec prefix (+ / !)", "medium", 0, "exec",
      "ExecStart=", "CWE-250", "T1548", "CIS v8 5.4",
      "'+' runs the command with full privileges outside the sandbox; '!' bypasses User= "
      "credential switching. Every sandboxing directive is ignored for that command.",
      safe="# Drop the '+'/'!' prefix or move the step into a separate root-only unit",
      aggressive="", scored=False)
def _r_exec_priv(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    hits = [f"{k}={e['raw'][:60]}" for k, e in f.execs if e["full_priv"]]
    if hits:
        return _fail(", ".join(hits[:3]), u.where("ExecStart"))
    return (PASS, "no privileged prefixes", "")

@rule("SDX-110", "Shell wrapper with -c", "low", 0, "exec",
      "ExecStart=", "CWE-78", "T1059.004", "CIS v8 2.7",
      "Wrapping commands in 'sh -c' re-introduces shell parsing (globbing, expansion of "
      "environment-controlled values) and hides the real binary from analysis.",
      safe="# Call the binary directly in ExecStart=", aggressive="", scored=False)
def _r_exec_shell(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    hits = []
    for k, e in f.execs:
        a = e["argv"]
        if a and os.path.basename(a[0]) in SHELLS and "-c" in a[1:3]:
            hits.append(f"{k}={' '.join(a[:3])[:60]}")
    if hits:
        return _fail(", ".join(hits[:3]), u.where("ExecStart"))
    return (PASS, "no shell wrappers", "")

@rule("SDX-111", "Security prerequisite failure ignored ('-' prefix)", "high", 0, "exec",
      "ExecStartPre=", "CWE-754", "T1562.001", "CIS v8 4.1",
      "A '-' prefix makes systemd ignore the exit status. When the command sets permissions, "
      "firewall rules or MAC profiles, the service silently starts unprotected.",
      safe="# Remove the '-' prefix from security-relevant ExecStartPre= lines", aggressive="",
      scored=False)
def _r_ignore(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    hits = []
    for k, e in f.execs:
        if k in ("ExecStartPre", "ExecStartPost", "ExecCondition", "ExecStart") and e["ignore"]:
            if SECURITY_PREREQ_RE.search(" ".join(e["argv"])):
                hits.append(f"{k}={e['raw'][:70]}")
    if hits:
        return _fail(", ".join(hits[:3]), u.where("ExecStartPre"))
    return (PASS, "no ignored security prerequisites", "")

@rule("SDX-112", "Restart without rate limit", "medium", 0, "availability",
      "Restart= / StartLimitIntervalSec=", "CWE-400", "T1499.004", "CIS v8 4.1",
      "Restart=always with StartLimitIntervalSec=0 or RestartSec=0 restarts a crashing (or "
      "exploited) service forever, enabling brute-force of ASLR/canaries and log flooding.",
      safe="[Unit]\nStartLimitIntervalSec=300\nStartLimitBurst=5\n[Service]\nRestartSec=5s",
      aggressive="[Unit]\nStartLimitIntervalSec=300\nStartLimitBurst=3\n[Service]\nRestartSec=10s",
      scored=False)
def _r_restart(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    r = (u.get("Restart") or "no").lower()
    if r in ("no",):
        return (PASS, "Restart=no", "")
    sli = u.get("StartLimitIntervalSec", "Unit") or u.get("StartLimitInterval", "Unit") or u.get("StartLimitInterval")
    slb = u.get("StartLimitBurst", "Unit") or u.get("StartLimitBurst")
    rs = (u.get("RestartSec") or "100ms").strip().lower()
    problems = []
    if sli is not None and sli.strip() in ("0", "infinity", "0s"):
        problems.append(f"StartLimitIntervalSec={sli}")
    if slb is not None and slb.isdigit() and int(slb) > 50:
        problems.append(f"StartLimitBurst={slb}")
    if rs in ("0", "0s", "0ms"):
        problems.append("RestartSec=0")
    if problems:
        return _fail(f"Restart={r} with " + ", ".join(problems), u.where("Restart"))
    return (PASS, f"Restart={r} with default limits", "")

@rule("SDX-113", "Unit file or drop-in writable by non-root", "critical", 0, "integrity",
      "unit file", "CWE-732", "T1543.002", "CIS v8 4.1",
      "Anyone who can edit a system unit or its drop-ins can change ExecStart= and gain "
      "root on the next start/reload.",
      safe="# chown root:root <unit>; chmod 0644 <unit>",
      aggressive="# chown root:root <unit>; chmod 0644 <unit>",
      kinds=("service", "socket"), scored=False, scope="system")
def _r_ufile(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    hits: List[str] = []
    for p in [u.path] + u.dropins:
        for kind, desc in path_write_issues(ctx.root, p, ctx.check_owner):
            if kind in ("world", "group", "nonroot"):
                hits.append(desc)
    if hits:
        uniq = list(dict.fromkeys(hits))
        return _fail("; ".join(uniq[:3]), u.path)
    return (PASS, "unit files root-owned and not writable by others", "")

@rule("SDX-114", "Dangerous ambient capabilities", "high", 0, "privilege",
      "AmbientCapabilities=", "CWE-250", "T1068", "CIS v8 5.4",
      "Ambient capabilities are handed to an unprivileged process at exec. CAP_SYS_ADMIN, "
      "CAP_DAC_OVERRIDE, CAP_SETUID etc. make the 'unprivileged' user root-equivalent.",
      safe="# Narrow AmbientCapabilities= to e.g. CAP_NET_BIND_SERVICE", aggressive="",
      scored=False)
def _r_amb(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    bad = sorted(c for c in f.ambient if c in DANGEROUS_CAPS and _SEV_RANK[DANGEROUS_CAPS[c][0]] >= 2)
    if bad:
        return _fail("ambient: " + ", ".join(bad[:5]), u.where("AmbientCapabilities"))
    return (PASS, "no dangerous ambient capabilities", "")

@rule("SDX-115", "ReadWritePaths overly broad", "high", 0, "filesystem",
      "ReadWritePaths=", "CWE-732", "T1543.002", "CIS v8 3.3",
      "ReadWritePaths=/ (or /etc, /usr, /var ...) negates ProtectSystem=. Grant only the "
      "service's own state directories (StateDirectory=, LogsDirectory=).",
      safe="# Replace broad ReadWritePaths= with StateDirectory=/LogsDirectory=", aggressive="",
      scored=False)
def _r_rwp(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    broad = []
    for v in u.words("ReadWritePaths"):
        p = v.lstrip("-+").rstrip("/") or "/"
        if p in SENSITIVE_RW_PATHS:
            broad.append(p)
    if broad:
        return _fail("ReadWritePaths=" + " ".join(broad), u.where("ReadWritePaths"))
    return (PASS, "ReadWritePaths scoped", "")

@rule("SDX-116", "Sensitive host path bind-mounted", "high", 0, "filesystem",
      "BindPaths=", "CWE-668", "T1611", "CIS v8 3.3",
      "Binding the Docker/containerd socket, /, /etc or /proc into a sandbox hands the "
      "service a direct escape route.",
      safe="# Remove the sensitive BindPaths= entry or use BindReadOnlyPaths=", aggressive="",
      scored=False)
def _r_bind(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    hits = []
    worst = "info"
    for v in u.words("BindPaths"):
        src = v.lstrip("-").split(":", 1)[0].rstrip("/") or "/"
        sev = SENSITIVE_BIND_PATHS.get(src)
        if sev:
            hits.append(src)
            if _SEV_RANK[sev] > _SEV_RANK[worst]:
                worst = sev
    if hits:
        return _fail(f"[{worst}] BindPaths: " + ", ".join(hits), u.where("BindPaths"))
    return (PASS, "no sensitive writable binds", "")

@rule("SDX-117", "Privileged supplementary group", "high", 0, "identity",
      "Group= / SupplementaryGroups=", "CWE-269", "T1078.003", "CIS v8 5.4",
      "Membership in docker, disk, shadow, adm, sudo, lxd ... is equivalent to (or leaks "
      "data usable for) root access.",
      safe="# Remove privileged groups from SupplementaryGroups=", aggressive="", scored=False)
def _r_group(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    gs = [g for g in u.words("SupplementaryGroups") + ([u.get("Group")] if u.get("Group") else [])
          if g in PRIVILEGED_GROUPS]
    if gs:
        return _fail("groups: " + ", ".join(sorted(set(gs))), u.where("SupplementaryGroups") or u.where("Group"))
    return (PASS, "no privileged groups", "")

@rule("SDX-118", "Service runs as shared 'nobody'", "low", 0, "identity",
      "User=", "CWE-266", "T1078", "CIS v8 5.4",
      "nobody is shared by many daemons and NFS; a compromise of one exposes all files "
      "owned by nobody. Prefer DynamicUser=yes or a dedicated account.",
      safe="DynamicUser=yes", aggressive="DynamicUser=yes", scored=False, scope="system")
def _r_nobody(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f and f.user in ("nobody", "65534") and not f.dynamic:
        return _fail(f"User={f.user}", u.where("User"))
    return (PASS, "not nobody", "")

@rule("SDX-119", "NotifyAccess=all", "low", 0, "integrity",
      "NotifyAccess=", "CWE-345", "T1562", "CIS v8 4.1",
      "Any process in the cgroup (including forked attacker code) can send sd_notify "
      "status, watchdog and MAINPID updates.",
      safe="NotifyAccess=main", aggressive="NotifyAccess=main", scored=False)
def _r_notify(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if (u.get("NotifyAccess") or "").lower() == "all":
        return _fail("NotifyAccess=all", u.where("NotifyAccess"))
    return (PASS, "NotifyAccess restricted", "")

@rule("SDX-120", "Cgroup delegation enabled", "medium", 0, "kernel",
      "Delegate=", "CWE-269", "T1611", "CIS v8 4.1",
      "Delegate=yes hands the cgroup subtree to the service (container managers only). "
      "Elsewhere it widens resource-control and escape surface.",
      safe="# Remove Delegate=yes unless this is a container runtime", aggressive="", scored=False)
def _r_deleg(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = (u.get("Delegate") or "no").lower()
    if v not in _BOOL_F:
        return _fail(f"Delegate={v}", u.where("Delegate"))
    return (PASS, "no delegation", "")

@rule("SDX-121", "Network-facing root service without seccomp", "high", 0, "exposure",
      "User= + SystemCallFilter=", "CWE-250", "T1190", "CIS v8 12.2",
      "A service reachable from the network that runs as root with no syscall filter is "
      "the highest-value remote exploitation target on the host.",
      safe="SystemCallFilter=~@cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @swap",
      aggressive="SystemCallFilter=@system-service", scored=False, scope="system")
def _r_rootnet(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f is None:
        return None
    if f.root and f.network and not u.all("SystemCallFilter"):
        why = "listens on all interfaces" if f.listen_all else "network daemon"
        return _fail(f"root + {why} + no SystemCallFilter", "")
    return (PASS, "not a root network service without seccomp", "")

_WEAKEN_KEYS: List[Tuple[str, Callable[[Optional[str]], bool]]] = [
    ("NoNewPrivileges", lambda v: parse_bool(v) is True),
    ("PrivateTmp", lambda v: parse_bool(v) is True),
    ("PrivateDevices", lambda v: parse_bool(v) is True),
    ("PrivateNetwork", lambda v: parse_bool(v) is True),
    ("ProtectSystem", lambda v: (v or "").lower() in ("strict", "full", "yes", "true")),
    ("ProtectHome", lambda v: (v or "").lower() in ("yes", "read-only", "tmpfs", "true")),
    ("ProtectKernelModules", lambda v: parse_bool(v) is True),
    ("ProtectKernelTunables", lambda v: parse_bool(v) is True),
    ("DynamicUser", lambda v: parse_bool(v) is True),
    ("RestrictSUIDSGID", lambda v: parse_bool(v) is True),
    ("MemoryDenyWriteExecute", lambda v: parse_bool(v) is True),
    ("User", lambda v: bool(v) and v not in ("root", "0")),
]

@rule("SDX-122", "Drop-in weakens vendor hardening", "medium", 0, "integrity",
      "*.d/*.conf", "CWE-693", "T1562.001", "CIS v8 4.2",
      "A drop-in override disables protection that the packaged unit enabled — either a "
      "debugging leftover or deliberate tampering.",
      safe="# Review and remove the weakening drop-in", aggressive="", scored=False,
      kinds=("service",))
def _r_weaken(u: Unit, f: Optional[Facts], ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if not u.dropins:
        return (NA, "no drop-ins", "")
    hits = []
    for key, good in _WEAKEN_KEYS:
        bv = u.base_get(key)
        mv = u.get(key)
        if good(bv) and not good(mv):
            hits.append(f"{key}: {bv} → {mv if mv else '(reset)'} via {u.where(key) or 'drop-in'}")
    bsc = u.base.get("Service", {}).get("SystemCallFilter")
    if bsc and not u.all("SystemCallFilter"):
        hits.append("SystemCallFilter reset by drop-in")
    bcap = u.base.get("Service", {}).get("CapabilityBoundingSet")
    if bcap is not None and effective_caps(bcap) is not None and effective_caps(u.all("CapabilityBoundingSet")) is None:
        hits.append("CapabilityBoundingSet reset by drop-in")
    if hits:
        return _fail("; ".join(hits[:4]), u.dropins[-1])
    return (PASS, "drop-ins do not weaken vendor settings", "")
