# `ciwatch` — GitHub Actions Security Auditor & CI Tampering Forensics

**By [VIEH Security](https://github.com/viehgroup) (VIEH Group)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-green.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#installation)

> **Audit your `.github/workflows/*.yml` files and hunt git history for reverted `wfx`-style CI secret stealers in seconds.**

`ciwatch` is a zero-dependency **CI/CD Security Scanner and Git Forensics Tool** built to catch GitHub Actions supply-chain attacks, AI-in-CI prompt/script injections, secret-leaking debug flags, and silent workflow tampering (such as the November 2026 `wfx` campaign that injected secret-stealing workflows and reverted commits within minutes).

---

## What `ciwatch` Catches

| Rule | Severity | What It Detects |
|---|---|---|
| `CIW001` | Critical | `pull_request_target` checking out untrusted PR head (`PwnRequest`) |
| `CIW002` | Critical/High | Untrusted `${{ github.event.* }}` interpolation in `run:` or AI action prompts |
| `CIW003` | High | Unpinned third-party Actions (`@v4` / `@main` instead of 40-char commit SHA) |
| `CIW004` | High/Medium | `permissions: write-all` or missing least-privilege `permissions:` block |
| `CIW005` | Critical | Secret exfiltration commands (`curl`/`wget` + tokens, `printenv \| curl`, `wfx` IOCs) |
| `CIW006` | High | `show_full_output: true` and debug flags that dump secrets into public logs |
| `CIW007` | High | `runs-on: self-hosted` exposed on PR or comment triggers |
| `FOR001`–`FOR003` | Critical/High | Git history forensics: `wfx` IOC commits, reverted `.github/workflows/` edits, and newly added `package.json` `postinstall` hooks |

---

## Installation

```bash
pip install -e .
# or with pipx
pipx install .
```

Zero external runtime dependencies — pure Python 3.10+ standard library.

---

## Quick Start

```bash
# Audit .github/workflows/*.yml in the current repo
ciwatch scan .

# Audit workflows + hunt git history for reverted CI tampering
ciwatch scan . --hunt

# Run git forensics only
ciwatch hunt . --limit 200

# Export SARIF (GitHub Code Scanning) or Dark-Mode HTML Report
ciwatch scan . --format sarif --out ciwatch.sarif --fail-on high
ciwatch scan . --format html --out ciwatch-report.html
```

---

## GitHub Actions Integration

```yaml
- uses: viehgroup/ciwatch@v0.1.0
  with:
    path: "."
    fail-on: "high"
    sarif-file: "ciwatch-results.sarif"
```

---

## Part of the VIEH Security AI-Era Suite

* [`mcpwatch`](https://github.com/viehgroup/mcpwatch) — Runtime MCP firewall & anti-rug-pull proxy
* **`ciwatch`** — **GitHub Actions security auditor & CI tampering forensics**
* [`agentscan`](https://github.com/viehgroup/agentscan) — Static scanner for AI agent configs & MCP files
* [`ghostwatch`](https://github.com/viehgroup/ghostwatch) — Hidden prompt-injection scanner for docs, PDFs & issues
* [`slopwatch`](https://github.com/viehgroup/slopwatch) — Catch hallucinated & typosquatted packages before install
* [`bumpwatch`](https://github.com/viehgroup/bumpwatch) — Check dependency updates for hijacked releases
* [`extwatch`](https://github.com/viehgroup/extwatch) — Catch backdoored VS Code, Cursor & Windsurf extensions

---

## License

MIT License — Copyright (c) 2026 **VIEH Security (VIEH Group)**.
