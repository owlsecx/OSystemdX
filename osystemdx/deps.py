

#!/usr/bin/env python3
# ============================================================
#        OSystemdX — systemd Service Sandboxing & Exposure Scorer
#     Units | Drop-ins | Sandbox | Capabilities | Syscalls | Sockets
#      Secrets | ExecPaths | Score | Grade | Override | Compare
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Offline unit discovery across the full systemd search
#          path (/etc, /run, /usr/local/lib, /usr/lib, /lib,
#          *.control, transient, generators) + user units
#   [NEW]  Drop-in merging (*.d/*.conf) with correct precedence:
#          same-name masking, template, prefix and type-level dirs,
#          empty-assignment resets and per-directive provenance
#   [NEW]  Exposure score 0.0–10.0 from 31 weighted sandboxing
#          directives (User/DynamicUser, NoNewPrivileges, Protect*,
#          Private*, Restrict*, SystemCallFilter, capabilities ...)
#   [NEW]  Implied-setting awareness (DynamicUser, PrivateDevices,
#          PrivateNetwork, NNP side-effects)
#   [NEW]  Risk checks: secrets in Environment= (masked), secrets
#          on command lines, world/non-root writable ExecStart,
#          relative paths, '-' ignore-failure on security prereqs,
#          sockets on 0.0.0.0, restart storms, weakening drop-ins
#   [NEW]  Grades A…F + systemd-style SAFE/OK/MEDIUM/EXPOSED/UNSAFE
#   [NEW]  Hardened override.conf generator (safe / aggressive)
#   [NEW]  CWE / MITRE ATT&CK / CIS Controls v8 mapping
#   [NEW]  Snapshot compare (score deltas, new / fixed findings)
#   [NEW]  Exports: TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Self-test demo with weak + hardened unit trees
#   [NEW]  Strictly read-only — never touches the analysed system
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
