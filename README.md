# 🩺 RepoDoctor

> Zero-dependency Python CLI for auditing repository health, secret hygiene, merge conflicts, and GitHub Actions workflows.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)

## ✨ Checks

- 🔐 **Secret Hygiene:** Flags leaked GitHub PATs, AWS access keys, and private key PEM headers while redacting matched values in output.
- ⚔️ **Merge Conflict Markers:** Detects unresolved conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`) left in tracked text files.
- 📁 **Repository Baseline:** Checks for `README.md`, `LICENSE`, `.gitignore`, and unignored `.env` files.
- ⚙️ **CI Workflow Notices:** Flags older GitHub Actions tags targeting Node 20.
- 📊 **Health Score & CI Gate:** Outputs a `0–100` score, JSON reports (`--json`), and strict non-zero exit codes (`--strict`).

## 🚀 Quick Start

```bash
git clone https://github.com/Madhu-36/RepoDoctor.git
cd RepoDoctor
pip install .

# Audit current repository
repodoctor scan .

# Fail CI on high-severity findings
repodoctor scan . --strict

# Emit JSON report
repodoctor scan . --json
```

## 🧪 Tests

```bash
pip install pytest .
python -m pytest tests/ -v
```
