<h1 align="center">🦉 OSystemdX</h1>

<p align="center"><b>systemd Service Sandboxing & Exposure Scorer</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCore"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSystemdX is an offline, read-only systemd service sandboxing and exposure scorer that discovers units across the full search path and merges drop-ins with correct precedence. It computes a 0.0-10.0 exposure score from 31 weighted sandboxing directives (User/DynamicUser, NoNewPrivileges, Protect*, Restrict*, SystemCallFilter and more) and flags secrets, writable ExecStart paths and 0.0.0.0 sockets. It can generate a hardened override.conf and exports TXT/MD/JSON/CSV/SARIF.

---

## ✨ Features

- Offline unit discovery across /etc, /run, /usr/local/lib, /usr/lib, /lib plus user and transient units
- Drop-in merging (*.d/*.conf) with correct precedence, masking, resets and per-directive provenance
- Exposure score 0.0-10.0 from 31 weighted sandboxing directives with implied-setting awareness
- Risk checks: secrets in Environment=, writable/relative ExecStart, 0.0.0.0 sockets and restart storms
- Hardened override.conf generator (safe / aggressive) and two-snapshot compare
- A..F grades, CWE/MITRE/CIS Controls mapping and TXT/MD/JSON/CSV/SARIF export

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSystemdX.git
cd OSystemdX
pip install .          # installs the `OSystemdX` command
# or run it without installing:
python3 -m osystemdx
```

## 🚀 Usage

```bash
OSystemdX                                # interactive menu
OSystemdX --scan --format sarif -o systemd.sarif
OSystemdX --unit /etc/systemd/system/myapp.service
OSystemdX --scan --top 10 --fail-on high
OSystemdX --override nginx.service --profile aggressive
OSystemdX --help

# without installing:
python3 -m osystemdx --help
```

## 🗂️ Project layout

A Python package (`osystemdx/`): `cli`, `compare`, `config`, `constants`, `context`, `demo`, `deps`, `directives`, `discovery`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `menu`, `override`, `parser`, `paths`, `registry`, `render`, `risk_checks`, `save`, `scoring`, `search_paths`, `socket_checks`, `ui`, `unit_model`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSystemdX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
