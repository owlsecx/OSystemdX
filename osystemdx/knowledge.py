

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Set, Tuple, re
from .unit_model import split_words

# ═══════════════════════════════════════════════════════════════
# CAPABILITIES, SYSCALL GROUPS & KNOWLEDGE TABLES
# ═══════════════════════════════════════════════════════════════

ALL_CAPS: List[str] = [
    "CAP_AUDIT_CONTROL", "CAP_AUDIT_READ", "CAP_AUDIT_WRITE", "CAP_BLOCK_SUSPEND",
    "CAP_BPF", "CAP_CHECKPOINT_RESTORE", "CAP_CHOWN", "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_IPC_LOCK",
    "CAP_IPC_OWNER", "CAP_KILL", "CAP_LEASE", "CAP_LINUX_IMMUTABLE",
    "CAP_MAC_ADMIN", "CAP_MAC_OVERRIDE", "CAP_MKNOD", "CAP_NET_ADMIN",
    "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_RAW", "CAP_PERFMON",
    "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYSLOG",
    "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_CHROOT", "CAP_SYS_MODULE",
    "CAP_SYS_NICE", "CAP_SYS_PACCT", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO",
    "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_WAKE_ALARM",
]

# capability → (severity, why it is dangerous)
DANGEROUS_CAPS: Dict[str, Tuple[str, str]] = {
    "CAP_SYS_ADMIN":       ("critical", "the 'new root': mount, namespaces, BPF, quotas, many escapes"),
    "CAP_SYS_MODULE":      ("critical", "load kernel modules → full kernel compromise"),
    "CAP_SYS_PTRACE":      ("high",     "trace/inject into any process, read secrets from memory"),
    "CAP_SYS_RAWIO":       ("high",     "raw I/O ports and /dev/mem access"),
    "CAP_DAC_OVERRIDE":    ("high",     "bypass all file read/write/execute permission checks"),
    "CAP_DAC_READ_SEARCH": ("high",     "read any file (open_by_handle_at escape primitive)"),
    "CAP_SETUID":          ("high",     "become any user including root"),
    "CAP_SETGID":          ("high",     "join any group (shadow, disk, docker ...)"),
    "CAP_SETFCAP":         ("high",     "grant file capabilities to arbitrary binaries"),
    "CAP_SETPCAP":         ("medium",   "modify process capability sets"),
    "CAP_CHOWN":           ("medium",   "take ownership of any file"),
    "CAP_FOWNER":          ("medium",   "bypass owner checks (chmod any file)"),
    "CAP_NET_ADMIN":       ("high",     "reconfigure firewall, routing, interfaces"),
    "CAP_NET_RAW":         ("medium",   "raw sockets: sniffing and spoofing"),
    "CAP_BPF":             ("high",     "load BPF programs (kernel attack surface)"),
    "CAP_PERFMON":         ("medium",   "perf events, kernel pointer exposure"),
    "CAP_MAC_ADMIN":       ("high",     "reconfigure AppArmor/SELinux policy"),
    "CAP_MAC_OVERRIDE":    ("high",     "override mandatory access control"),
    "CAP_SYS_BOOT":        ("medium",   "reboot / kexec a new kernel"),
    "CAP_SYS_TIME":        ("medium",   "change the system clock (log/cert tampering)"),
    "CAP_MKNOD":           ("medium",   "create device nodes"),
    "CAP_LINUX_IMMUTABLE": ("medium",   "clear immutable/append-only flags"),
    "CAP_SYS_CHROOT":      ("low",      "chroot (escape helper)"),
    "CAP_SYSLOG":          ("low",      "read kernel log / kptr"),
    "CAP_AUDIT_CONTROL":   ("medium",   "disable kernel auditing"),
    "CAP_SYS_RESOURCE":    ("low",      "override resource limits"),
    "CAP_KILL":            ("low",      "signal any process"),
    "CAP_IPC_OWNER":       ("low",      "bypass IPC permission checks"),
    "CAP_CHECKPOINT_RESTORE": ("medium", "checkpoint/restore primitives"),
}

DANGEROUS_SYSCALL_GROUPS: List[str] = [
    "@privileged", "@mount", "@module", "@raw-io", "@reboot", "@swap",
    "@debug", "@cpu-emulation", "@obsolete", "@clock", "@resources",
]

SENSITIVE_RW_PATHS: List[str] = [
    "/", "/etc", "/usr", "/var", "/home", "/root", "/boot", "/lib", "/lib64",
    "/bin", "/sbin", "/opt", "/srv", "/proc", "/sys", "/dev", "/run", "/var/lib",
]

SENSITIVE_BIND_PATHS: Dict[str, str] = {
    "/var/run/docker.sock": "critical", "/run/docker.sock": "critical",
    "/run/containerd/containerd.sock": "critical", "/run/podman/podman.sock": "critical",
    "/": "critical", "/etc": "high", "/root": "high", "/etc/shadow": "critical",
    "/proc": "high", "/sys": "high", "/dev": "high", "/boot": "high",
    "/var/lib/docker": "high", "/home": "medium",
}

PRIVILEGED_GROUPS: Set[str] = {
    "root", "wheel", "sudo", "admin", "adm", "disk", "shadow", "docker",
    "lxd", "libvirt", "kvm", "video", "kmem", "systemd-journal", "staff",
}

SECRET_KEY_RE = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|"
    r"CREDENTIAL|AUTH|BEARER|_KEY$|^KEY$|DSN$|CONN(ECTION)?[_-]?STR|SESSION|COOKIE|SALT)",
    re.I)
SECRET_VALUE_RES: List[Tuple[str, "re.Pattern[str]"]] = [
    ("URL with embedded credentials", re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.I)),
    ("AWS access key id",             re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token",                  re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Slack token",                   re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("JWT",                           re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}")),
    ("private key block",             re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY")),
]
SECRET_ARG_RE = re.compile(
    r"(?:^|\s)(--?(?:password|passwd|pass|secret|token|api-?key|auth|access-key|"
    r"private-key|credentials?)(?:=|\s+)(\S+))", re.I)
_PLACEHOLDER_RE = re.compile(r"^(\$\{?[A-Z_]+\}?|%[a-zA-Z]|<.*>|changeme|\*+|x+|file:.*|@.*|/.*)$", re.I)

SECURITY_PREREQ_RE = re.compile(
    r"\b(chmod|chown|setfacl|setcap|iptables|ip6tables|nft|apparmor_parser|aa-enforce|"
    r"setenforce|restorecon|semodule|mount|umount|ufw|firewall-cmd|sysctl|install\s+-m|"
    r"mkdir\s+-m|openssl|update-ca|chattr|auditctl|modprobe\s+-r)\b")

NETWORK_DAEMON_HINTS: List[str] = [
    "nginx", "httpd", "apache", "sshd", "named", "bind9", "unbound", "dnsmasq",
    "postfix", "exim", "dovecot", "mysqld", "mariadbd", "postgres", "redis",
    "mongod", "memcached", "rabbitmq", "kafka", "elasticsearch", "grafana",
    "prometheus", "node_exporter", "haproxy", "squid", "vsftpd", "proftpd",
    "smbd", "nmbd", "cupsd", "avahi", "rpcbind", "nfsd", "openvpn", "wireguard",
    "tomcat", "java", "gunicorn", "uwsgi", "node", "consul", "vault", "etcd",
    "chronyd", "ntpd", "snmpd", "xinetd", "vnc", "rsyncd", "lighttpd", "caddy",
]

SHELLS: Set[str] = {"sh", "bash", "dash", "zsh", "ksh", "busybox", "ash", "fish"}

def effective_caps(values: List[str], was_reset: bool = False) -> Optional[Set[str]]:
    """Compute the effective capability set from (merged) assignments.
    None means 'unrestricted' (never set); an empty assignment means no caps."""
    if not values:
        return set() if was_reset else None
    cur: Optional[Set[str]] = set() if was_reset else None
    for v in values:
        toks = v.split()
        inverted = False
        if toks and toks[0].startswith("~"):
            inverted = True
            toks[0] = toks[0][1:]
            if not toks[0]:
                toks = toks[1:]
        caps = {t.upper() if t.upper().startswith("CAP_") else "CAP_" + t.upper() for t in toks if t}
        if inverted:
            base = set(ALL_CAPS) if cur is None else cur
            cur = base - caps
        else:
            cur = caps if cur is None else (cur | caps)
    return cur if cur is not None else set()

def parse_exec(value: str) -> Dict[str, Any]:
    """Split an Exec*= line into prefixes, path and argv."""
    v = value.strip()
    prefixes = ""
    while v and v[0] in "-@:+!|":
        prefixes += v[0]
        v = v[1:]
    argv = split_words(v)
    path = argv[0] if argv else ""
    if "@" in prefixes and len(argv) > 1:
        argv = [argv[0]] + argv[2:]
    return {"raw": value, "prefixes": prefixes, "path": path, "argv": argv,
            "ignore": "-" in prefixes,
            "full_priv": "+" in prefixes or "!" in prefixes}

def env_pairs(values: List[str]) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for v in values:
        for tok in split_words(v):
            if "=" in tok:
                k, val = tok.split("=", 1)
                out.append((k, val))
    return out

def parse_umask(v: Optional[str]) -> Optional[int]:
    if v is None:
        return None
    try:
        return int(v, 8)
    except ValueError:
        return None

def parse_listen(v: str) -> Dict[str, Any]:
    """Classify a ListenStream/ListenDatagram/ListenSequentialPacket value."""
    s = v.strip()
    if s.startswith("/") or s.startswith("@"):
        return {"type": "unix", "addr": s, "port": None, "all": False}
    if re.fullmatch(r"\d+", s):
        return {"type": "inet", "addr": "*", "port": int(s), "all": True}
    m = re.fullmatch(r"\[([^\]]*)\]:(\d+)", s)
    if m:
        a = m.group(1).split("%")[0]
        return {"type": "inet6", "addr": a, "port": int(m.group(2)), "all": a in ("::", "")}
    m = re.fullmatch(r"([^:]+):(\d+)", s)
    if m:
        a = m.group(1)
        return {"type": "inet", "addr": a, "port": int(m.group(2)), "all": a in ("0.0.0.0", "*")}
    if s.startswith("vsock:"):
        return {"type": "vsock", "addr": s, "port": None, "all": False}
    return {"type": "other", "addr": s, "port": None, "all": False}
