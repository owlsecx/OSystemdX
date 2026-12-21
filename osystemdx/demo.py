

from __future__ import annotations
from .deps import Dict, List, Path, Tuple, json, os, shutil, tempfile, traceback
from .compare import compare_snapshots
from .context import Ctx
from .discovery import discover
from .export import EXPORTERS, report_to_json, report_to_sarif
from .override import apply_override_text, generate_override
from .registry import RULES
from .render import render_table, render_unit
from .scoring import analyze_unit, find_report, scan, summarize
from .ui import C, color, err, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# SELF-TEST DEMO
# ═══════════════════════════════════════════════════════════════

_DEMO_FILES: Dict[str, str] = {
    # ---- weak tree -------------------------------------------------
    "weak/lib/systemd/system/weakapp.service": """\
[Unit]
Description=Deliberately weak demo application
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStartPre=-/usr/bin/chmod 0600 /etc/weakapp/secret.key
ExecStart=/opt/weakapp/bin/weakapp --listen 0.0.0.0:8080 \\
          --password=SuperS3cretPass
Environment="DB_PASSWORD=hunter2hunter2" "API_URL=https://svc:pw123@api.example.org/v1"
Environment=LOG_LEVEL=debug
Restart=always
RestartSec=0
PrivateTmp=yes
ProtectSystem=full
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ReadWritePaths=/
NotifyAccess=all
SupplementaryGroups=docker
UMask=0000

[Install]
WantedBy=multi-user.target
""",
    "weak/lib/systemd/system/weakapp.service.d/10-harden.conf": """\
# vendor drop-in that WOULD harden — masked by /etc copy of the same name
[Service]
NoNewPrivileges=yes
ProtectHome=yes
""",
    "weak/etc/systemd/system/weakapp.service.d/10-harden.conf": """\
[Service]
NoNewPrivileges=no
""",
    "weak/etc/systemd/system/weakapp.service.d/50-debug.conf": """\
# leftover debugging override
[Service]
PrivateTmp=no
ProtectSystem=no
""",
    "weak/lib/systemd/system/weakapp.socket": """\
[Unit]
Description=weakapp listeners

[Socket]
ListenStream=0.0.0.0:8080
ListenStream=/tmp/weakapp.sock
SocketMode=0666
Service=weakapp.service

[Install]
WantedBy=sockets.target
""",
    "weak/lib/systemd/system/weakcon.socket": """\
[Socket]
ListenStream=2222
Accept=yes
""",
    "weak/lib/systemd/system/weakcon@.service": """\
[Service]
User=nobody
ExecStart=weakcond --inetd
ExecStartPost=/bin/sh -c "echo connected >> /var/log/weakcon.log"
StandardInput=socket
""",
    # ---- hardened tree ----------------------------------------------
    "hard/lib/systemd/system/hardapp.service": """\
[Unit]
Description=Hardened demo application

[Service]
Type=notify
ExecStart=/usr/bin/hardapp --config /etc/hardapp.conf
Restart=on-failure
""",
    "hard/lib/systemd/system/service.d/10-owl-clock.conf": """\
# type-level drop-in applied to every service
[Service]
ProtectClock=yes
""",
    "hard/etc/systemd/system/hardapp.service.d/override.conf": """\
[Service]
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
PrivateUsers=yes
PrivateIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
DevicePolicy=closed
IPAddressDeny=any
UMask=0077
KeyringMode=private
RemoveIPC=yes
StateDirectory=hardapp
""",
}

_DEMO_EXEC = {
    "weak/opt/weakapp/bin/weakapp": 0o777,
    "weak/usr/bin/chmod": 0o755,
    "weak/bin/sh": 0o755,
    "hard/usr/bin/hardapp": 0o755,
}

def _build_demo(base: Path) -> Tuple[str, str]:
    for rel, text in _DEMO_FILES.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        os.chmod(p, 0o644)
    for rel, mode in _DEMO_EXEC.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(p, mode)
    # masked unit and absolute alias symlink in the hardened tree
    etc = base / "hard/etc/systemd/system"
    etc.mkdir(parents=True, exist_ok=True)
    os.symlink("/dev/null", etc / "legacy.service")
    os.symlink("/lib/systemd/system/hardapp.service", etc / "hardalias.service")
    return str(base / "weak"), str(base / "hard")

def run_demo(verbose: bool = True) -> int:
    """Build weak + hardened trees, verify detections, clean up. Returns exit code."""
    tmp = Path(tempfile.mkdtemp(prefix="osystemdx-demo-"))
    checks: List[Tuple[str, bool, str]] = []

    def chk(label: str, cond: bool, extra: str = "") -> None:
        checks.append((label, bool(cond), extra))

    try:
        weak_root, hard_root = _build_demo(tmp)
        wunits = discover(weak_root, include_user=False)
        hunits = discover(hard_root, include_user=False)
        wctx = Ctx(weak_root, wunits, check_owner=False)
        hctx = Ctx(hard_root, hunits, check_owner=False)
        wres = scan(weak_root, False, wunits)
        wres["_ctx"] = wctx
        wres["units"] = sorted((analyze_unit(u, wctx) for u in wunits), key=lambda r: -r["score"])
        wres["summary"] = summarize(wres["units"])
        hres = scan(hard_root, False, hunits)
        hres["_ctx"] = hctx
        hres["units"] = sorted((analyze_unit(u, hctx) for u in hunits), key=lambda r: -r["score"])
        hres["summary"] = summarize(hres["units"])

        w = find_report(wres, "weakapp.service")
        h = find_report(hres, "hardapp.service")
        chk("weak tree: weakapp.service discovered", w is not None)
        chk("hard tree: hardapp.service discovered", h is not None)
        if w is None or h is None:
            raise RuntimeError("demo units not discovered")
        wids = {f["rule"] for f in w["findings"]}
        hids = {f["rule"] for f in h["findings"]}
        chk(f"weakapp exposure ≥ 8.0 (got {w['score']})", w["score"] >= 8.0)
        chk(f"weakapp grade E/F (got {w['grade']})", w["grade"] in ("E", "F"))
        chk(f"hardapp exposure ≤ 1.5 (got {h['score']})", h["score"] <= 1.5)
        chk(f"hardapp grade A (got {h['grade']})", h["grade"] == "A")
        chk("hardapp has no high/critical findings",
            not any(f["severity"] in ("high", "critical") for f in h["findings"]))
        expected_weak = {
            "SDX-001": "runs as root", "SDX-002": "NNP disabled via masking drop-in",
            "SDX-003": "ProtectSystem reset by drop-in", "SDX-023": "no seccomp",
            "SDX-025": "CAP_SYS_ADMIN retained", "SDX-028": "UMask 0000",
            "SDX-101": "secrets in Environment", "SDX-103": "secret on cmdline",
            "SDX-104": "world-writable binary", "SDX-111": "'-' on chmod prereq",
            "SDX-112": "restart storm", "SDX-115": "ReadWritePaths=/",
            "SDX-117": "docker group", "SDX-119": "NotifyAccess=all",
            "SDX-121": "root network daemon w/o seccomp", "SDX-122": "drop-in weakens vendor",
        }
        for rid, why in expected_weak.items():
            chk(f"weakapp detects {rid} ({why})", rid in wids)
        env_f = next((f for f in w["findings"] if f["rule"] == "SDX-101"), None)
        chk("secrets are masked in output", env_f is not None and "hunter2hunter2" not in env_f["detail"]
            and "pw123" not in env_f["detail"])
        cmd_f = next((f for f in w["findings"] if f["rule"] == "SDX-103"), None)
        chk("cmdline secret masked", cmd_f is not None and "SuperS3cretPass" not in cmd_f["detail"])
        dps = [os.path.basename(os.path.dirname(os.path.dirname(d))) + "/" + os.path.basename(d) for d in w["dropins"]]
        chk("drop-in precedence: /etc 10-harden.conf masks /lib copy",
            any(d.startswith("/etc/") and d.endswith("10-harden.conf") for d in w["dropins"])
            and not any(d.startswith("/lib/") and d.endswith("10-harden.conf") for d in w["dropins"]),
            ", ".join(dps))
        chk("drop-ins applied in filename order (10 → 50)",
            [os.path.basename(d) for d in w["dropins"]] == ["10-harden.conf", "50-debug.conf"])
        ws = find_report(wres, "weakapp.socket")
        wc = find_report(wres, "weakcon.socket")
        wcs = find_report(wres, "weakcon@.service")
        chk("weakapp.socket: 0.0.0.0 listener (SDX-201)", ws is not None and any(f["rule"] == "SDX-201" for f in ws["findings"]))
        chk("weakapp.socket: SocketMode 0666 (SDX-202)", ws is not None and any(f["rule"] == "SDX-202" for f in ws["findings"]))
        chk("weakapp.socket: socket in /tmp (SDX-204)", ws is not None and any(f["rule"] == "SDX-204" for f in ws["findings"]))
        chk("weakcon.socket: Accept=yes w/o limits (SDX-203)", wc is not None and any(f["rule"] == "SDX-203" for f in wc["findings"]))
        chk("weakcon@.service: relative path (SDX-107)", wcs is not None and any(f["rule"] == "SDX-107" for f in wcs["findings"]))
        chk("weakcon@.service: sh -c wrapper (SDX-110)", wcs is not None and any(f["rule"] == "SDX-110" for f in wcs["findings"]))
        chk("weakcon@.service: User=nobody (SDX-118)", wcs is not None and any(f["rule"] == "SDX-118" for f in wcs["findings"]))
        chk("weakapp linked to its socket (network-facing)", w["network"] and "weakapp.socket" in w["sockets"])
        chk("type-level service.d drop-in applied (ProtectClock)", "SDX-013" not in hids)
        chk("DynamicUser implications honoured (no SDX-001/005/019)", not ({"SDX-001", "SDX-005", "SDX-019"} & hids))
        lg = find_report(hres, "legacy.service")
        chk("masked unit detected", lg is not None and lg["masked"])
        chk("alias symlink folded into target", "hardalias.service" in h["aliases"]
            and find_report(hres, "hardalias.service") is h)

        # override generation round-trip
        wu = next(u for u in wunits if u.name == "weakapp.service")
        ov_safe = generate_override(wu, w, wctx, "safe")
        ov_aggr = generate_override(wu, w, wctx, "aggressive")
        chk("safe override contains NoNewPrivileges=yes", "NoNewPrivileges=yes" in ov_safe)
        chk("aggressive override contains SystemCallFilter=@system-service", "SystemCallFilter=@system-service" in ov_aggr)
        chk("aggressive override narrows CapabilityBoundingSet", "CapabilityBoundingSet=" in ov_aggr)
        apply_override_text(wu, ov_aggr, "/etc/systemd/system/weakapp.service.d/zz-osystemdx.conf")
        w2 = analyze_unit(wu, wctx)
        chk(f"aggressive override cuts directive exposure {w['directive_score']} → {w2['directive_score']} (≥ 4.0)",
            w["directive_score"] - w2["directive_score"] >= 4.0)
        hu = next(u for u in hunits if u.name == "hardapp.service")
        ov_h = generate_override(hu, h, hctx, "aggressive")
        chk("hardened unit needs (almost) nothing", ov_h.count("\n[Service]") == 1 and ov_h.count("=yes") <= 2)

        # compare + exports
        snap_a = json.loads(report_to_json(wres))
        wres2 = dict(wres)
        wres2["units"] = [w2 if r["name"] == "weakapp.service" else r for r in wres["units"]]
        snap_b = json.loads(report_to_json(wres2))
        cmp_ = compare_snapshots(snap_a, snap_b)
        chk("compare: improvement detected", any(c["unit"].endswith("weakapp.service") for c in cmp_["improvements"]))
        rcmp = compare_snapshots(snap_b, snap_a)
        chk("compare: regression detected (reverse)", bool(rcmp["regressions"]))
        for fmt, fn in EXPORTERS.items():
            out = fn(wres, "info")
            good = bool(out.strip())
            if fmt in ("json", "sarif"):
                try:
                    json.loads(out)
                except ValueError:
                    good = False
            chk(f"export {fmt.upper()} renders", good)
        sar = json.loads(report_to_sarif(wres))
        chk("SARIF has results with rule ids", bool(sar["runs"][0]["results"]) and
            all(r["ruleId"] in RULES for r in sar["runs"][0]["results"]))
        chk("all rule metadata complete", all(r["cwe"].startswith("CWE-") and r["mitre"].startswith("T")
                                              for r in RULES.values()))

        if verbose:
            print_header("OSystemdX Self-Test (demo)")
            render_table(wres["units"] + hres["units"])
            print()
            render_unit(w, "medium", verbose=False)
            section("Generated aggressive override for weakapp.service (excerpt)")
            for line in ov_aggr.splitlines()[:18]:
                print("  │ " + color(line, C.DIM if line.startswith("#") else C.GREEN))
    except Exception as e:  # report as failed check, still clean up
        chk(f"demo raised {type(e).__name__}: {e}", False)
        if verbose:
            traceback.print_exc()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, okk, _ in checks if okk)
    if verbose:
        section(f"Checks ({passed}/{len(checks)})")
        for label, okk, extra in checks:
            mark = color("[✔]", C.GREEN) if okk else color("[✘]", C.RED + C.BOLD)
            print(f"  {mark} {label}" + (color(f"  ({extra})", C.DIM) if extra and not okk else ""))
        print()
        if passed == len(checks):
            ok(f"All {len(checks)} demo checks passed — temporary trees removed.")
        else:
            err(f"{len(checks) - passed} demo check(s) failed.")
    return 0 if passed == len(checks) else 3
