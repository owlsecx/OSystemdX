

from __future__ import annotations
from .deps import Optional, Tuple
from .context import Ctx, Facts
from .finding_model import _SEV_RANK
from .knowledge import DANGEROUS_CAPS, DANGEROUS_SYSCALL_GROUPS, parse_umask
from .registry import FAIL, NA, PARTIAL, PASS, _b, rule
from .unit_model import Unit, _BOOL_F, _BOOL_T

# ═══════════════════════════════════════════════════════════════
# SCORED SANDBOXING DIRECTIVES (weighted exposure)
# ═══════════════════════════════════════════════════════════════

@rule("SDX-001", "Service runs as root", "high", 10, "identity",
      "User= / DynamicUser=", "CWE-250", "T1068", "CIS v8 5.4",
      "The service runs with uid 0. Any code-execution bug in the daemon becomes "
      "a full root compromise. Use a dedicated User= or DynamicUser=yes.",
      safe="# User=<dedicated-account>   (create it first, or use DynamicUser=yes)",
      aggressive="DynamicUser=yes", scope="system")
def _r_user(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.dynamic:
        return (PASS, "DynamicUser=yes (ephemeral unprivileged uid)", u.where("DynamicUser"))
    if f.root:
        return (FAIL, "User= not set (defaults to root)" if not f.user else f"User={f.user}", u.where("User"))
    return (PASS, f"runs as {f.user}", u.where("User"))

@rule("SDX-002", "NoNewPrivileges not enabled", "high", 6, "privilege",
      "NoNewPrivileges=", "CWE-269", "T1548.001", "CIS v8 4.1",
      "Without NoNewPrivileges, the process and its children may gain privileges "
      "through setuid/setgid binaries or file capabilities.",
      safe="NoNewPrivileges=yes", aggressive="NoNewPrivileges=yes")
def _r_nnp(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.nnp_explicit:
        return (PASS, "NoNewPrivileges=yes", u.where("NoNewPrivileges"))
    if f.nnp_explicit is False:
        return (FAIL, "NoNewPrivileges explicitly disabled", u.where("NoNewPrivileges"))
    if f.nnp_implied_by:
        return (PASS, "implied by " + ", ".join(f.nnp_implied_by[:3]), "")
    return (FAIL, "NoNewPrivileges not set", "")

@rule("SDX-003", "File system not write-protected (ProtectSystem)", "high", 6, "filesystem",
      "ProtectSystem=", "CWE-732", "T1543.002", "CIS v8 4.1",
      "ProtectSystem=strict makes the whole OS hierarchy read-only except paths "
      "listed in ReadWritePaths=/StateDirectory=. 'full' protects /usr, /boot, /efi and /etc.",
      safe="ProtectSystem=full", aggressive="ProtectSystem=strict")
def _r_psys(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    ps = f.protect_system
    if ps == "strict":
        return (PASS, "ProtectSystem=strict", u.where("ProtectSystem"))
    if ps in ("full", "yes"):
        return (PARTIAL, f"ProtectSystem={ps} (strict recommended)", u.where("ProtectSystem"))
    return (FAIL, "ProtectSystem not set — /usr, /etc writable", u.where("ProtectSystem"))

@rule("SDX-004", "Home directories accessible (ProtectHome)", "medium", 5, "filesystem",
      "ProtectHome=", "CWE-552", "T1552.001", "CIS v8 3.3",
      "Without ProtectHome the service can read SSH keys, browser profiles and "
      "credentials in /home, /root and /run/user.",
      safe="ProtectHome=read-only", aggressive="ProtectHome=yes")
def _r_phome(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    ph = f.protect_home
    if ph in ("yes", "tmpfs"):
        return (PASS, f"ProtectHome={ph}", u.where("ProtectHome"))
    if ph == "read-only":
        return (PARTIAL, "ProtectHome=read-only (homes still readable)", u.where("ProtectHome"))
    return (FAIL, "ProtectHome not set", u.where("ProtectHome"))

@rule("SDX-005", "Shared /tmp (PrivateTmp)", "medium", 4, "filesystem",
      "PrivateTmp=", "CWE-377", "T1574", "CIS v8 4.1",
      "A shared /tmp exposes the service to symlink/race attacks and lets it read "
      "other processes' temporary files.",
      safe="PrivateTmp=yes", aggressive="PrivateTmp=yes")
def _r_ptmp(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.private_tmp:
        return (PASS, "PrivateTmp=yes" + (" (implied by DynamicUser)" if f.dynamic and not u.flag("PrivateTmp") else ""), u.where("PrivateTmp"))
    return (FAIL, "PrivateTmp not set", u.where("PrivateTmp"))

@rule("SDX-006", "Physical devices accessible (PrivateDevices)", "medium", 5, "devices",
      "PrivateDevices=", "CWE-250", "T1006", "CIS v8 4.1",
      "Without PrivateDevices the service sees /dev/sda, /dev/mem and similar raw devices.",
      safe="PrivateDevices=yes", aggressive="PrivateDevices=yes")
def _r_pdev(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "PrivateDevices")

@rule("SDX-007", "Host network namespace shared (PrivateNetwork)", "low", 3, "network",
      "PrivateNetwork=", "CWE-668", "T1046", "CIS v8 4.4",
      "Services that need no network should run with PrivateNetwork=yes (loopback only). "
      "Network-facing daemons legitimately need the host namespace (weight reduced).",
      safe="", aggressive="PrivateNetwork=yes")
def _r_pnet(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.private_network:
        return (PASS, "PrivateNetwork=yes", u.where("PrivateNetwork"))
    if f.network:
        return (PARTIAL, "network-facing service — host namespace expected", "")
    return (FAIL, "PrivateNetwork not set and no network need detected", "")

@rule("SDX-008", "User namespace not isolated (PrivateUsers)", "low", 3, "identity",
      "PrivateUsers=", "CWE-250", "T1068", "CIS v8 4.1",
      "PrivateUsers=yes maps all other users to nobody and confines capabilities to a "
      "user namespace.", safe="", aggressive="PrivateUsers=yes")
def _r_pusers(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "PrivateUsers")

@rule("SDX-009", "Kernel tunables writable (ProtectKernelTunables)", "medium", 4, "kernel",
      "ProtectKernelTunables=", "CWE-15", "T1562.001", "CIS v8 4.1",
      "Without it /proc/sys and /sys are writable: the service may disable ASLR, "
      "enable IP forwarding, or weaken kernel hardening.",
      safe="ProtectKernelTunables=yes", aggressive="ProtectKernelTunables=yes")
def _r_pkt(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "ProtectKernelTunables")

@rule("SDX-010", "Kernel modules loadable (ProtectKernelModules)", "high", 5, "kernel",
      "ProtectKernelModules=", "CWE-269", "T1547.006", "CIS v8 4.1",
      "A compromised root service may load a malicious kernel module (rootkit).",
      safe="ProtectKernelModules=yes", aggressive="ProtectKernelModules=yes")
def _r_pkm(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "ProtectKernelModules")

@rule("SDX-011", "Kernel log accessible (ProtectKernelLogs)", "low", 3, "kernel",
      "ProtectKernelLogs=", "CWE-532", "T1070.002", "CIS v8 8.2",
      "Access to /dev/kmsg and syslog(2) allows reading kernel pointers and "
      "injecting forged kernel log lines.",
      safe="ProtectKernelLogs=yes", aggressive="ProtectKernelLogs=yes")
def _r_pkl(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "ProtectKernelLogs")

@rule("SDX-012", "Control groups writable (ProtectControlGroups)", "low", 3, "kernel",
      "ProtectControlGroups=", "CWE-269", "T1611", "CIS v8 4.1",
      "Writable /sys/fs/cgroup enables classic release_agent container/sandbox escapes.",
      safe="ProtectControlGroups=yes", aggressive="ProtectControlGroups=yes")
def _r_pcg(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = (u.get("ProtectControlGroups") or "").lower()
    if v in _BOOL_T or v in ("strict", "private"):
        return (PASS, f"ProtectControlGroups={v}", u.where("ProtectControlGroups"))
    return (FAIL, "ProtectControlGroups not set", u.where("ProtectControlGroups"))

@rule("SDX-013", "System clock writable (ProtectClock)", "low", 3, "kernel",
      "ProtectClock=", "CWE-15", "T1070.006", "CIS v8 8.4",
      "Changing the clock undermines log correlation, TOTP, Kerberos and certificate validation.",
      safe="ProtectClock=yes", aggressive="ProtectClock=yes")
def _r_pclk(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "ProtectClock")

@rule("SDX-014", "Hostname changeable (ProtectHostname)", "low", 2, "kernel",
      "ProtectHostname=", "CWE-15", "T1036", "CIS v8 4.1",
      "The service may change the host/domain name seen by every other process.",
      safe="ProtectHostname=yes", aggressive="ProtectHostname=yes")
def _r_phost(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "ProtectHostname")

@rule("SDX-015", "Other processes visible in /proc (ProtectProc)", "low", 3, "proc",
      "ProtectProc=", "CWE-200", "T1057", "CIS v8 3.3",
      "ProtectProc=invisible hides other users' processes (and their cmdlines/environ).",
      safe="ProtectProc=invisible", aggressive="ProtectProc=invisible")
def _r_pproc(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = (u.get("ProtectProc") or "default").lower()
    if v in ("invisible", "noaccess"):
        return (PASS, f"ProtectProc={v}", u.where("ProtectProc"))
    if v == "ptraceable":
        return (PARTIAL, "ProtectProc=ptraceable", u.where("ProtectProc"))
    return (FAIL, "ProtectProc not restricted", u.where("ProtectProc"))

@rule("SDX-016", "Full /proc exposed (ProcSubset)", "low", 2, "proc",
      "ProcSubset=", "CWE-200", "T1082", "CIS v8 3.3",
      "ProcSubset=pid hides /proc/sys, /proc/kallsyms and other kernel interfaces.",
      safe="", aggressive="ProcSubset=pid")
def _r_psub(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = (u.get("ProcSubset") or "all").lower()
    if v == "pid":
        return (PASS, "ProcSubset=pid", u.where("ProcSubset"))
    return (FAIL, "ProcSubset=all", u.where("ProcSubset"))

@rule("SDX-017", "Namespace creation unrestricted (RestrictNamespaces)", "medium", 5, "kernel",
      "RestrictNamespaces=", "CWE-269", "T1611", "CIS v8 4.1",
      "Unprivileged user namespaces are a large kernel attack surface used by many "
      "local privilege escalation exploits.",
      safe="RestrictNamespaces=yes", aggressive="RestrictNamespaces=yes")
def _r_rns(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = (u.get("RestrictNamespaces") or "").strip()
    if not v or v.lower() in _BOOL_F:
        return (FAIL, "RestrictNamespaces not set", u.where("RestrictNamespaces"))
    if v.lower() in _BOOL_T:
        return (PASS, "RestrictNamespaces=yes", u.where("RestrictNamespaces"))
    if v.startswith("~"):
        denied = set(v[1:].split())
        if {"user", "mnt", "net"} <= denied:
            return (PARTIAL, f"deny-list {v}", u.where("RestrictNamespaces"))
        return (FAIL, f"weak deny-list {v}", u.where("RestrictNamespaces"))
    allowed = v.split()
    return (PARTIAL, "allows: " + ", ".join(allowed), u.where("RestrictNamespaces"))

@rule("SDX-018", "Realtime scheduling allowed (RestrictRealtime)", "low", 2, "kernel",
      "RestrictRealtime=", "CWE-400", "T1499", "CIS v8 4.1",
      "Realtime scheduling lets a compromised service starve the CPU (local DoS).",
      safe="RestrictRealtime=yes", aggressive="RestrictRealtime=yes")
def _r_rrt(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "RestrictRealtime")

@rule("SDX-019", "SUID/SGID file creation allowed (RestrictSUIDSGID)", "medium", 4, "privilege",
      "RestrictSUIDSGID=", "CWE-276", "T1548.001", "CIS v8 4.1",
      "The service may plant setuid/setgid binaries as a persistence or escalation backdoor.",
      safe="RestrictSUIDSGID=yes", aggressive="RestrictSUIDSGID=yes")
def _r_rsuid(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.restrict_suid:
        return (PASS, "RestrictSUIDSGID=yes" + (" (implied by DynamicUser)" if f.dynamic and not u.flag("RestrictSUIDSGID") else ""), u.where("RestrictSUIDSGID"))
    return (FAIL, "RestrictSUIDSGID not set", u.where("RestrictSUIDSGID"))

@rule("SDX-020", "Execution domain changeable (LockPersonality)", "low", 2, "kernel",
      "LockPersonality=", "CWE-693", "T1211", "CIS v8 4.1",
      "personality(2) changes can re-enable legacy behaviours (e.g. READ_IMPLIES_EXEC).",
      safe="LockPersonality=yes", aggressive="LockPersonality=yes")
def _r_lpers(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "LockPersonality")

@rule("SDX-021", "W^X memory not enforced (MemoryDenyWriteExecute)", "medium", 3, "memory",
      "MemoryDenyWriteExecute=", "CWE-119", "T1055", "CIS v8 10.5",
      "Without W^X an exploited service can map writable+executable memory for shellcode. "
      "Not compatible with JIT runtimes (Java, Node, LuaJIT, PHP-JIT).",
      safe="", aggressive="MemoryDenyWriteExecute=yes")
def _r_mdwe(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "MemoryDenyWriteExecute")

@rule("SDX-022", "Socket address families unrestricted (RestrictAddressFamilies)", "medium", 5, "network",
      "RestrictAddressFamilies=", "CWE-668", "T1095", "CIS v8 4.4",
      "Unrestricted families include AF_PACKET (sniffing), AF_NETLINK (kernel config) and "
      "exotic protocols with a history of kernel bugs.",
      safe="", aggressive="RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
def _r_raf(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    vals = u.all("RestrictAddressFamilies")
    if not vals:
        return (FAIL, "RestrictAddressFamilies not set (all families allowed)", "")
    joined = " ".join(vals).strip()
    if joined.lower() == "none":
        return (PASS, "RestrictAddressFamilies=none", u.where("RestrictAddressFamilies"))
    if joined.startswith("~"):
        return (PARTIAL, f"deny-list only: {joined}", u.where("RestrictAddressFamilies"))
    fams = set(joined.upper().split())
    risky = sorted(fams & {"AF_PACKET", "AF_NETLINK", "AF_BLUETOOTH", "AF_ALG", "AF_KEY", "AF_XDP"})
    if risky:
        return (PARTIAL, "allow-list includes " + ", ".join(risky), u.where("RestrictAddressFamilies"))
    return (PASS, "allow-list: " + " ".join(sorted(fams)), u.where("RestrictAddressFamilies"))

@rule("SDX-023", "System calls unfiltered (SystemCallFilter)", "high", 7, "syscalls",
      "SystemCallFilter=", "CWE-693", "T1068", "CIS v8 4.1",
      "A seccomp allow-list (@system-service) blocks the syscalls most kernel exploits rely on "
      "(keyctl, bpf, userfaultfd, mount, ptrace, kexec ...).",
      safe="SystemCallFilter=~@cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @swap",
      aggressive="SystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\nSystemCallErrorNumber=EPERM")
def _r_scf(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    vals = u.all("SystemCallFilter")
    if not vals:
        return (FAIL, "no seccomp filter", "")
    allow = [v for v in vals if not v.startswith("~")]
    deny = " ".join(v[1:] for v in vals if v.startswith("~")).split()
    if allow:
        groups = " ".join(allow).split()
        bad = [g for g in groups if g in DANGEROUS_SYSCALL_GROUPS and g not in deny]
        if bad:
            return (PARTIAL, "allow-list permits " + ", ".join(bad), u.where("SystemCallFilter"))
        return (PASS, "allow-list: " + " ".join(groups[:6]), u.where("SystemCallFilter"))
    core = {"@mount", "@module", "@raw-io", "@reboot", "@swap", "@debug"}
    if "@privileged" in deny or core <= set(deny):
        return (PARTIAL, "deny-list only: ~" + " ".join(deny[:8]), u.where("SystemCallFilter"))
    return (FAIL, "weak deny-list: ~" + " ".join(deny[:8]), u.where("SystemCallFilter"))

@rule("SDX-024", "Foreign syscall ABIs allowed (SystemCallArchitectures)", "low", 3, "syscalls",
      "SystemCallArchitectures=", "CWE-693", "T1211", "CIS v8 4.1",
      "x32/i386 ABIs on x86-64 bypass naive seccomp filters; restrict to native.",
      safe="SystemCallArchitectures=native", aggressive="SystemCallArchitectures=native")
def _r_sca(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = " ".join(u.all("SystemCallArchitectures")).strip()
    if v == "native":
        return (PASS, "SystemCallArchitectures=native", u.where("SystemCallArchitectures"))
    if v:
        return (PARTIAL, f"SystemCallArchitectures={v}", u.where("SystemCallArchitectures"))
    return (FAIL, "not restricted", "")

@rule("SDX-025", "Capability bounding set too broad", "high", 8, "privilege",
      "CapabilityBoundingSet=", "CWE-250", "T1068", "CIS v8 5.4",
      "The bounding set limits what the process can ever gain. Unset means all "
      "~40 capabilities, including CAP_SYS_ADMIN and CAP_SYS_MODULE.",
      safe="CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_PTRACE CAP_SYS_RAWIO CAP_SYS_BOOT CAP_MAC_ADMIN CAP_MAC_OVERRIDE CAP_BPF CAP_SYS_TIME CAP_LINUX_IMMUTABLE CAP_MKNOD CAP_SETFCAP",
      aggressive="CapabilityBoundingSet=", scope="system")
def _r_cbs(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.caps is None:
        if not f.root and not f.ambient:
            return (PARTIAL, "unset (unprivileged user, but no bounding set)", "")
        return (FAIL, "CapabilityBoundingSet not set — all capabilities available", "")
    bad = sorted(c for c in f.caps if c in DANGEROUS_CAPS and _SEV_RANK[DANGEROUS_CAPS[c][0]] >= 3)
    if bad:
        return (FAIL if any(DANGEROUS_CAPS[c][0] == "critical" for c in bad) else PARTIAL,
                "retains " + ", ".join(bad[:6]) + (" …" if len(bad) > 6 else ""),
                u.where("CapabilityBoundingSet"))
    if not f.caps:
        return (PASS, "empty bounding set", u.where("CapabilityBoundingSet"))
    return (PASS, "retains " + ", ".join(sorted(f.caps)[:5]), u.where("CapabilityBoundingSet"))

@rule("SDX-026", "Device access policy open (DevicePolicy)", "low", 2, "devices",
      "DevicePolicy=", "CWE-284", "T1006", "CIS v8 4.1",
      "DevicePolicy=closed (or PrivateDevices=yes) restricts device node access via cgroup BPF.",
      safe="", aggressive="DevicePolicy=closed")
def _r_devp(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = (u.get("DevicePolicy") or "auto").lower()
    if v in ("closed", "strict") or f.private_devices:
        return (PASS, f"DevicePolicy={v}" if v != "auto" else "implied by PrivateDevices=yes", u.where("DevicePolicy"))
    if u.all("DeviceAllow"):
        return (PARTIAL, "DeviceAllow= set with DevicePolicy=auto", u.where("DeviceAllow"))
    return (FAIL, "DevicePolicy=auto", "")

@rule("SDX-027", "No IP egress/ingress firewall (IPAddressDeny)", "low", 3, "network",
      "IPAddressDeny=", "CWE-923", "T1041", "CIS v8 4.4",
      "IPAddressDeny=any plus a narrow IPAddressAllow= limits exfiltration and lateral "
      "movement from a compromised service.",
      safe="", aggressive="IPAddressDeny=any\nIPAddressAllow=localhost")
def _r_ipd(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.private_network:
        return (PASS, "implied by PrivateNetwork=yes", "")
    vals = " ".join(u.all("IPAddressDeny")).lower().split()
    if "any" in vals or ("0.0.0.0/0" in vals and "::/0" in vals):
        return (PASS, "IPAddressDeny=any", u.where("IPAddressDeny"))
    if vals:
        return (PARTIAL, "partial deny list: " + " ".join(vals[:4]), u.where("IPAddressDeny"))
    return (FAIL, "no IP filter", "")

@rule("SDX-028", "Permissive file creation mask (UMask)", "low", 2, "filesystem",
      "UMask=", "CWE-276", "T1222", "CIS v8 3.3",
      "Default UMask=0022 creates world-readable files; 0000/0002 creates world-writable files.",
      safe="UMask=0027", aggressive="UMask=0077")
def _r_umask(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    m = parse_umask(u.get("UMask"))
    if m is None:
        return (FAIL, "UMask not set (0022: files world-readable)", "")
    if not m & 0o002:
        return (FAIL, f"UMask={oct(m)[2:].zfill(4)} creates world-writable files", u.where("UMask"))
    if m & 0o007 == 0o007:
        return (PASS, f"UMask={oct(m)[2:].zfill(4)}", u.where("UMask"))
    return (PARTIAL, f"UMask={oct(m)[2:].zfill(4)} (others can read)", u.where("UMask"))

@rule("SDX-029", "Kernel keyring shared (KeyringMode)", "low", 2, "identity",
      "KeyringMode=", "CWE-668", "T1552.004", "CIS v8 3.3",
      "KeyringMode=shared/inherit lets the service see keys of other processes of the same uid.",
      safe="KeyringMode=private", aggressive="KeyringMode=private", scope="system")
def _r_keyr(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    v = (u.get("KeyringMode") or "private").lower()
    if v == "private":
        return (PASS, "KeyringMode=private" + (" (default)" if not u.has("KeyringMode") else ""), u.where("KeyringMode"))
    return (FAIL, f"KeyringMode={v}", u.where("KeyringMode"))

@rule("SDX-030", "SysV IPC objects not removed (RemoveIPC)", "low", 1, "identity",
      "RemoveIPC=", "CWE-459", "T1559", "CIS v8 4.1",
      "Leftover shared memory/semaphores/message queues may leak data between runs. "
      "Only meaningful for non-root users.",
      safe="", aggressive="RemoveIPC=yes", scope="system")
def _r_ripc(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    if f.root:
        return (NA, "root service (RemoveIPC has no effect)", "")
    if f.remove_ipc:
        return (PASS, "RemoveIPC=yes", u.where("RemoveIPC"))
    return (FAIL, "RemoveIPC not set", "")

@rule("SDX-031", "IPC namespace shared (PrivateIPC)", "low", 1, "identity",
      "PrivateIPC=", "CWE-668", "T1559", "CIS v8 4.1",
      "PrivateIPC=yes gives the service its own SysV IPC and POSIX message queue namespace.",
      safe="", aggressive="PrivateIPC=yes")
def _r_pipc(u: Unit, f: Facts, ctx: Ctx) -> Optional[Tuple[str, str, str]]:
    return _b(u, "PrivateIPC")
