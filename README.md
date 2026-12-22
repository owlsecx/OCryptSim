<h1 align="center">🦉 OCryptSim</h1>

<p align="center"><b>Ransomware Behavior Simulator</b><br/>
/tmp sandbox · Dry-run by default · Detection checklist · MITRE coverage export · Config save/load</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OAttack"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Run only on systems you own or have explicit written permission to test, and only inside the approved /tmp sandbox. Unauthorised use is illegal.

## 📌 Overview

OCryptSim safely emulates ransomware-like behaviour chains inside an approved /tmp sandbox for purple-team and detection engineering. It is non-destructive by default (dry-run/monitor) and only writes reversible artefacts when explicitly allowed. Use it to exercise EDR, XDR, and SIEM detections without harming production data.

## ✨ Features

- Sandboxed ransomware-behaviour modules limited to an approved /tmp target
- Dry-run/monitor mode by default; `--execute` required to write reversible artefacts
- Selectable modules, speed controls, and capped file counts for safe drills
- Auto-cleanup and report/log paths constrained under the sandbox
- MITRE coverage export and detection-oriented reporting
- Config save/load for repeatable incident-response exercises

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OCryptSim.git
cd OCryptSim
pip install .          # installs the `OCryptSim` command
# or run it without installing:
python3 -m ocryptsim
```

## 🚀 Usage

```bash
OCryptSim                 # interactive menu
OCryptSim --dry-run --module 1 --count 10
OCryptSim --target /tmp/ocryptsim_lab --execute --auto-cleanup
OCryptSim --mitre-export --report-dir /tmp/ocryptsim_lab/reports
OCryptSim --detections
OCryptSim --help

# without installing:
python3 -m ocryptsim --help
```

## 🗂️ Project layout

A Python package (`ocryptsim/`): `deps`, `ui`, `constants`, `config`, `artifacts`, `engine`, `detections`, `modules`, `menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCryptSim/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
