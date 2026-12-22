<h1 align="center">🦉 ORadiusX</h1>

<p align="center"><b>Offline AAA / RADIUS Server Configuration Auditor</b><br/>
FreeRADIUS 2.x/3.x · clients & secrets · BlastRADIUS · EAP/TLS · LDAP · SQL · proxy · users · perms</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000" alt="Category Audit"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ORadiusX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Offline by design — ORadiusX only reads files, never modifies them and makes no network connections. Audit only systems you own or are authorised to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

ORadiusX is an **offline, read-only** security auditor for **FreeRADIUS** 2.x /
3.x (`radiusd` / `raddb` trees). It parses the whole config with its own stdlib
**FreeRADIUS parser** (sections, pairs, unlang words, quoted strings, `${var}`
expansion) and checks **clients.conf** secrets (default `testing123`, short,
guessable or reused secrets, `0.0.0.0/0` clients, Message-Authenticator /
**BlastRADIUS** CVE-2024-3596, `limit_proxy_state`), **radiusd.conf** run-as
user, core dumps, password logging, vulnerable OpenSSL, `status_server` and
wildcard listeners, **EAP/TLS** (min version, cipher list, key password, CRL,
MD5/LEAP, MSCHAPv2, inner tunnels, bootstrap test certs), **LDAP / SQL / proxy /
detail / linelog**, the **users** file and **virtual servers**, plus
world-readable secrets and private keys. Secrets are masked; every finding
carries a **CWE** and **MITRE ATT&CK** mapping; targets are scored and graded
**A+…F**, with export to **TXT / MD / JSON / CSV / SARIF 2.1.0**.

## 💭 Why I built this

RADIUS is the quiet gatekeeper for Wi-Fi, VPN and switch access, yet a single
`testing123` shared secret or a `0.0.0.0/0` client turns it into an open door —
and BlastRADIUS showed how a missing Message-Authenticator breaks the protocol
outright. Reviewing a raddb tree by hand across dozens of included files is slow
and error-prone. I wanted one dependency-free tool that parses FreeRADIUS the way
the server does, knows the modern pitfalls (BlastRADIUS, weak EAP, inner-tunnel
leaks), and produces CI-friendly SARIF with real CWE/ATT&CK context.

## ✨ Features

- Audits **clients.conf**, **radiusd.conf**, **EAP/TLS**, **LDAP/SQL/proxy**, **users** file, **virtual servers** and **permissions**
- **BlastRADIUS** (CVE-2024-3596) Message-Authenticator / `limit_proxy_state` checks
- Own stdlib **FreeRADIUS config parser** with `${var}` expansion
- Secret, default-secret and private-key detection — always **masked**
- **CWE + MITRE ATT&CK** on every rule; **A+…F** scoring and grading
- Offline **discovery** of a host or a mounted image/backup (`--root`)
- Export **TXT / MD / JSON / CSV / SARIF**; `--fail-on` / `--min-severity` for CI
- **Hardened templates**, a `--demo` self-test and secret masking
- Interactive menu TUI and a non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ORadiusX.git
cd ORadiusX
pip install .        # stdlib only, no dependencies
# or: python3 -m oradiusx
```

## 🚀 Usage

```bash
ORadiusX                                        # interactive menu
ORadiusX /etc/raddb                             # auto-detect a whole raddb tree
ORadiusX --clients /etc/raddb/clients.conf      # audit clients.conf
ORadiusX --root /mnt/image --sarif -o oradiusx.sarif --fail-on high
ORadiusX --scan                                 # discover configs on this host
ORadiusX --list-rules --format md
ORadiusX --explain ORX-001
ORadiusX --template > raddb-hardened.conf
ORadiusX --demo                                 # self-test
```

## 🗂️ Project layout

A Python package (`oradiusx/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `finding_model`, `rule_catalogue`, `path_helpers`,
`knowledge_base`, `radius_parser`, `value_helpers`, `users_parser`, `tree`, the
check groups (`checks_access`, `checks_crypto`, `checks_backends`,
`checks_policy`), `audit_checks`, `discovery`, `safe_run`, `orchestration`,
`rendering`, `exports`, `save_clipboard`, `demo_selftest`, `hardened_templates`,
`interactive_modules`, `menu`, `cli_non_interactive` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ORadiusX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
