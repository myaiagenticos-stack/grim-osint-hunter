# GRIM OSINT Hunter ♾️

[![Release](https://img.shields.io/github/v/release/myaiagenticos-stack/grim-osint-hunter?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/grim-osint-hunter/releases/latest) [![Stars](https://img.shields.io/github/stars/myaiagenticos-stack/grim-osint-hunter?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/grim-osint-hunter/stargazers) [![License](https://img.shields.io/github/license/myaiagenticos-stack/grim-osint-hunter?color=16A34A&labelColor=07120D)](LICENSE) [![CI](https://github.com/myaiagenticos-stack/grim-osint-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/myaiagenticos-stack/grim-osint-hunter/actions/workflows/ci.yml)

![GRIM OSINT Hunter demo](docs/demo.png)

🚀 **Quickstart:** `pipx install git+https://github.com/myaiagenticos-stack/grim-osint-hunter` then `grim-hunter username torvalds` — username search is free; breach check needs your own (paid) HIBP API key.


**Find where a username exists in public — and whether an email appears in known breaches. Politely, transparently, and with zero dependencies.**

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-1.0.0-orange)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)

GRIM OSINT Hunter checks whether a username has a **public profile** across
150+ sites, and — using **your own** Have I Been Pwned (HIBP) API key — whether
an email address appears in known data breaches (breach **metadata only**).
It runs as a CLI and as an MCP server for AI agents. Pure Python 3.11+
standard library: nothing to install beyond Python itself.

---

## ⛔ Hard safety line — read this first

This tool is built with a non-negotiable boundary:

- **Breach data comes only from the official HIBP API**, using **your own**
  `HIBP_API_KEY`. No other breach source, no scraped dumps, no third-party
  "leak search" services.
- **Metadata only.** You get breach names, dates, and the *categories* of data
  exposed (e.g. "Email addresses", "Passwords" as a category label). You will
  **never** get passwords, password hashes, or any leaked record content —
  this tool does not fetch, store, or display them, ever.
- **Public profile existence only.** Username checks request the same public
  profile URL anyone can open in a browser and record whether it exists.
  No login, no private data, no scraping behind authentication.
- **Authorized use only.** Use this on yourself, your own accounts, or targets
  you are explicitly authorized to assess (e.g. your own organization, a
  contracted security assessment, defensive brand/impersonation monitoring).
  Do not use it to stalk, harass, dox, or profile people without authorization.
- **Polite by design.** Requests are rate-limited, identify themselves with an
  honest User-Agent, and **respect HTTP 429** (rate-limit) responses — a site
  that says "slow down" gets slowed down for, not hammered.
- **Your key stays yours.** `HIBP_API_KEY` is read from your environment,
  sent only to HIBP over HTTPS, and never written into reports or logs.

If you need leaked passwords or private data, this is the wrong tool — by design.

---

## ✨ Features

- 🔎 **Username search across 150+ sites** — social, dev, gaming, forums, and more
- 📧 **Email breach check** via the official HIBP API (metadata only, your key)
- 🎯 **`hunt` mode** — username + email in one run, with an HTML/CSV report
- 📋 **Site listing** — see exactly which sites are checked
- 🤖 **MCP server mode** — expose the checks as tools for AI agents (stdio)
- 🪶 **Zero dependencies** — Python 3.11+ standard library only
- 🚦 **Honest results** — `found` / `not found` / `unknown (blocked)`; a bot-wall
  is reported as unknown, never guessed as "not found"
- 🐢 **Polite rate limiting** with 429 backoff

---

## 📦 Install

Requires **Python 3.11 or newer**.

### Option A — pipx (recommended for CLI tools)

```bash
pipx install git+https://github.com/myaiagenticos-stack/grim-osint-hunter
# or from a local checkout:
pipx install .
```

### Option B — virtual environment

```bash
git clone https://github.com/myaiagenticos-stack/grim-osint-hunter.git
cd grim-osint-hunter
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

> **PEP 668 note:** On Debian/Ubuntu/Zorin and other modern distros, plain
> `pip install` into the system Python is blocked ("externally-managed
> environment"). That is expected — use **pipx** or a **venv** as above.
> Do not use `--break-system-packages`.

Verify:

```bash
grim-hunter --help
```

---

## 🚀 Usage

### Check a username across all sites

```bash
grim-hunter username johndoe
```

### Check an email against HIBP breaches (metadata only)

```bash
export HIBP_API_KEY="your-own-hibp-key"
grim-hunter email you@example.com
```

Without `HIBP_API_KEY` set, the email check explains how to get a key and
exits cleanly — it never falls back to any other breach source.

### Full hunt: username + email + report

```bash
export HIBP_API_KEY="your-own-hibp-key"
grim-hunter hunt --username johndoe --email you@example.com --report report.html
```

`--report` writes a shareable report file (HTML; CSV where supported).
Reports can contain personal data — treat them accordingly and don't commit
them to git (the bundled `.gitignore` already excludes common report names).

### List the sites in the database

```bash
grim-hunter sites --list
```

### Run as an MCP server (for AI agents)

```bash
grim-hunter mcp
```

Example MCP client configuration (stdio transport):

```json
{
  "mcpServers": {
    "grim-osint-hunter": {
      "command": "grim-hunter",
      "args": ["mcp"],
      "env": {
        "HIBP_API_KEY": "your-own-hibp-key"
      }
    }
  }
}
```

The MCP mode exposes the same checks as tools, under the same safety rules:
public profile existence and HIBP breach metadata only.

---

## 📧 How the breach check works

1. You provide **your own** HIBP API key via the `HIBP_API_KEY` environment
   variable. The key is never hardcoded, never logged, and never included in
   reports.
2. The tool queries the **official Have I Been Pwned API**
   (`haveibeenpwned.com`) over HTTPS for that one email address.
3. HIBP returns breach **metadata**: breach name/title, breach date, and the
   categories of data classes involved. That metadata is what you see.
4. No passwords, hashes, or leaked record contents are requested or shown —
   the HIBP breach endpoint does not return them, and this tool adds no other
   source that would.

### Getting a HIBP API key

1. Go to <https://haveibeenpwned.com/API/Key>.
2. Subscribe to an API key plan (HIBP API access is a paid subscription;
   pricing is set by HIBP).
3. Set it in your environment — never paste it into code or commit it:

   ```bash
   export HIBP_API_KEY="your-own-hibp-key"
   ```

---

## 🗂️ Site database

The site list (150+ entries) is a **curated database maintained for this
project**: each entry records a site's public profile URL pattern and how a
"profile exists" vs "no such profile" response is recognized. It was built
for GRIM OSINT Hunter and is **not copied from Sherlock, WhatsMyName, or any
other project's database**. Run `grim-hunter sites --list` to see exactly
what is checked — no hidden targets.

---

## ⚠️ Honest limits

- **Sites may block bots.** Some sites return login walls, CAPTCHAs, or
  403/429 responses to automated requests. Those results are reported as
  **unknown/blocked** — the tool does not pretend a blocked check means
  "profile doesn't exist", and it does not try to evade bot protection.
- **HIBP needs a paid key.** Breach checking requires your own HIBP API
  subscription. Without it, username search still works; email breach
  checking does not.
- **Existence ≠ identity proof.** A public profile with username `johndoe`
  existing on a site does **not** prove it belongs to any particular person.
  Usernames collide, get reused, and get impersonated. Treat results as
  leads to verify, not as attribution.
- **Coverage is curated, not infinite.** 150+ sites is broad, not "the whole
  internet". Absence from the results means "not found on the checked sites",
  nothing more.
- **Breach metadata is only as complete as HIBP's corpus.** An email with no
  HIBP hits may still have been exposed in a breach HIBP doesn't hold.

---

## 🧪 Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
pip install pytest
python -m pytest -q
```

Tests run **without network access** and without any API key (HTTP is faked).
CI runs the suite on Python 3.11, 3.12, and 3.13.

---

## 👤 Author & credit

Created by **MirzaCyberHub (Usman Mirza)** — Offensive Security Researcher |
Linux Systems Engineer | AI Agent Architect.

> MIRZA CYBERHUB — ENGINEER THE IMPOSSIBLE.
> Security · Systems · Intelligence · Automation

## 📄 License

[MIT](LICENSE) — Copyright (c) 2026 MirzaCyberHub (Usman Mirza).
Per the MIT license, the copyright notice must be retained in all copies or
substantial portions of the software — that retained notice is the required credit.
---
## 🧬 MirzaCyberHub Ecosystem
[GRIM](https://github.com/myaiagenticos-stack/grim) · [GRIM Network](https://github.com/myaiagenticos-stack/grim-network) · [Binary Triage](https://github.com/myaiagenticos-stack/binary-triage) · [RouterSploit 2026](https://github.com/myaiagenticos-stack/routersploit-2026) · [GRIM OSINT Hunter](https://github.com/myaiagenticos-stack/grim-osint-hunter) · [👤 Profile](https://github.com/myaiagenticos-stack)

⭐ If this tool helps you, a star helps other researchers find it.
