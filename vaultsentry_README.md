# VaultSentry 🔑

> **A security tool that scans your code and finds accidentally exposed passwords, API keys, and secrets — before hackers do.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![Built by zeroFhacker](https://img.shields.io/badge/Built%20by-zeroFhacker-red?style=flat-square)](https://github.com/zeroFhacker)

---

## What Is This Tool?

Imagine you are building an app and you need a password to connect to your database. You type it directly into your code file to test it quickly. Then you upload your code to GitHub. That password is now **visible to anyone on the internet** — forever.

This happens every single day. It has caused some of the biggest company data breaches in history.

**VaultSentry scans your code automatically and warns you before it is too late.**

It finds:
- 🔑 API keys accidentally left in code files
- 🔒 Passwords hardcoded into configuration files
- 🗄️ Database connection strings with usernames and passwords
- 📜 Private encryption keys committed to repositories
- 🕰️ Secrets that were deleted from code but still exist in git history
- 🎲 Any suspicious random-looking string that statistically looks like a secret

---

## Who Is This For?

- **Developers** who want to make sure they have not accidentally committed secrets
- **Security teams** who need to audit codebases for exposed credentials
- **DevOps engineers** who want to block secrets from entering CI/CD pipelines
- **Companies** who want automatic scanning on every code commit

---

## How Does It Work?

VaultSentry uses three different scanning techniques:

### 1. Pattern Matching (80+ rules)
It knows what real secrets look like. An AWS key always starts with `AKIA`. A GitHub token always starts with `ghp_`. VaultSentry checks your entire codebase against 80+ known secret patterns from AWS, GitHub, Stripe, OpenAI, Anthropic, and many more.

### 2. Entropy Analysis (Mathematical detection)
This is the clever part. Real secrets are mathematically random — they have high "entropy". The word "hello" is predictable (low entropy). The string `xK9#mP2$vL5@nQ8` is unpredictable (high entropy). VaultSentry calculates the randomness of every string in your code and flags anything that looks like it could be a secret — even custom or obfuscated ones that pattern matching would miss.

### 3. Git History Archaeology
When you delete a file or remove a line of code, it disappears from your codebase. But git keeps a permanent record of everything that was ever committed. A hacker can scroll back through your entire commit history and find secrets you deleted months ago. VaultSentry scans every commit in your history so you know what is buried there.

---

## Before You Start — What You Need

You need two things installed on your computer before VaultSentry will work:

### Check 1 — Python
Open your Terminal (Mac/Linux) or Command Prompt (Windows) and type:
```
python3 --version
```
You should see something like `Python 3.10.0` or higher.

**If you see "command not found":**
- Mac: Download from [python.org/downloads](https://python.org/downloads)
- Windows: Download from [python.org/downloads](https://python.org/downloads) — tick "Add to PATH" during install
- Linux: Run `sudo apt install python3`

### Check 2 — Git
In the same Terminal, type:
```
git --version
```
You should see something like `git version 2.39.0`.

**If you see "command not found":**
- Mac: Run `xcode-select --install` in Terminal
- Windows: Download from [git-scm.com/downloads](https://git-scm.com/downloads)
- Linux: Run `sudo apt install git`

Once both commands return a version number, you are ready to install.

---

## Installation — Step by Step

Follow these steps exactly, one at a time. Copy and paste each command.

### Step 1 — Download VaultSentry

Open Terminal and run:
```bash
git clone https://github.com/zeroFhacker/vaultsentry.git
```
This downloads the VaultSentry folder to your computer.

### Step 2 — Enter the VaultSentry folder
```bash
cd vaultsentry
```
Your Terminal is now inside the VaultSentry folder.

### Step 3 — Create a virtual environment

A virtual environment is an isolated space for VaultSentry's dependencies. Think of it like a separate room where VaultSentry keeps all its tools without affecting the rest of your computer.

```bash
python3 -m venv venv
```
Wait for it to finish. You will see a new `venv` folder appear.

### Step 4 — Activate the virtual environment

**Mac / Linux:**
```bash
source venv/bin/activate
```

**Windows:**
```bash
venv\Scripts\activate
```

You will know it worked because your Terminal prompt will now start with `(venv)` like this:
```
(venv) your-computer-name vaultsentry %
```

> ⚠️ Important: Every time you open a new Terminal to use VaultSentry, you must activate the virtual environment again (Step 4). The other steps only need to be done once.

### Step 5 — Install dependencies

Dependencies are Python packages that VaultSentry needs to run. Install them with:
```bash
pip install -r requirements.txt
```
You will see a lot of text scrolling — that is normal. Wait for it to finish.

### Step 6 — Verify the installation

Run this to confirm everything installed correctly:
```bash
PYTHONPATH=. python -m vaultsentry.cli --help
```
You should see the VaultSentry help menu. If you do, the installation was successful.

---

## Using VaultSentry

### Scan a folder for secrets

Replace `./my-project` with the path to the folder you want to scan:
```bash
PYTHONPATH=. python -m vaultsentry.cli scan --path ./my-project
```

**Example output:**
```
 __   __           _ _   ____            _
 \ \ / /_ _ _   _| | |_/ ___|  ___ _ __ | |_ _ __ _   _
  \ V / _` | | | | | __\___ \ / _ \ '_ \| __| '__| | | |
   ...

Target: ./my-project

Scanner         Files Scanned   Findings
entropy_scanner      47            3
pattern_scanner      47            2

Risk Score: 72/100 — HIGH

CRITICAL findings:
  [pattern_scanner] config/settings.py:47 — AWS Access Key ID detected
  [entropy_scanner] .env:12 — High-entropy string detected (score: 5.94)

Report saved to reports/vaultsentry_20240115/
```

### Scan your current folder
```bash
PYTHONPATH=. python -m vaultsentry.cli scan --path .
```

### Scan AND check git history
```bash
PYTHONPATH=. python -m vaultsentry.cli scan --path . --include-history
```
This is slower but finds secrets buried in old commits.

### Use in CI/CD (GitHub Actions, Jenkins, etc.)
```bash
PYTHONPATH=. python -m vaultsentry.cli scan --path . --ci
```
In CI mode, VaultSentry exits with code 1 (fails the pipeline) if any secrets are found.

### Install as a git pre-commit hook
```bash
PYTHONPATH=. python -m vaultsentry.cli install-hook
```
After this, every time you run `git commit`, VaultSentry automatically scans your staged files first. If it finds a secret, the commit is blocked before the secret can enter git history.

---

## Understanding the Results

### Risk Score
VaultSentry gives your codebase a score from 0 to 100:

| Score | Label | What It Means |
|-------|-------|---------------|
| 0 | CLEAN | No secrets found |
| 1–9 | LOW | Minor issues — likely false positives |
| 10–39 | MEDIUM | Some suspicious strings — review them |
| 40–59 | HIGH | Real secrets likely present — act now |
| 60–79 | HIGH | Multiple secrets found — urgent action needed |
| 80–100 | CRITICAL | Serious exposure — rotate credentials immediately |

### Severity Levels

- 🔴 **CRITICAL** — A real secret with a known pattern (AWS key, GitHub token, private key). Rotate it immediately.
- 🟠 **HIGH** — Very likely a real secret. Review and rotate.
- 🟡 **MEDIUM** — Suspicious string. Review manually to confirm.
- 🔵 **LOW** — Possibly a secret. Low confidence — likely a false positive.

### What To Do When Secrets Are Found

1. **Do not panic** — finding it now is better than a hacker finding it
2. **Rotate the credential immediately** — go to the service (AWS, GitHub, etc.) and generate a new key
3. **Remove it from your code** — replace with an environment variable
4. **If it was ever committed to git** — purge it from history using `git-filter-repo`
5. **Check if it was used** — audit logs in the affected service for unauthorized access

---

## Keeping Secrets Safe — Best Practices

VaultSentry finds secrets after the fact. Here is how to prevent them in the first place:

### Use environment variables
Instead of:
```python
# BAD — never do this
api_key = "sk-abc123yourrealkey"
```

Do this:
```python
# GOOD — read from environment
import os
api_key = os.environ.get("API_KEY")
```

### Use a .env file (and add it to .gitignore)
Create a `.env` file:
```
API_KEY=sk-abc123yourrealkey
DATABASE_URL=postgres://user:password@localhost/mydb
```

Add to `.gitignore`:
```
.env
*.env
```

Now your secrets stay on your machine and are never committed.

### Use a secrets manager
For production systems, use:
- **AWS Secrets Manager**
- **HashiCorp Vault**
- **GitHub Actions Secrets**
- **Azure Key Vault**
- **Google Secret Manager**

---

## Running the Tests

To verify VaultSentry is working correctly on your machine:
```bash
pip install pytest
PYTHONPATH=. pytest tests/test_core.py -v
```

You should see 13 tests all marked as `PASSED`. If any fail, open an issue on GitHub.

---

## Configuration (Optional)

Copy the example config file:
```bash
cp config.example.yaml config.yaml
```

Open `config.yaml` in any text editor and adjust:
```yaml
# Raise this number to reduce false positives (default: 4.0, max: 6.0)
entropy_threshold: 4.0

# How many commits back to scan in git history (default: 500)
max_git_commits: 500

# Suppress false positives for specific files
allowlist:
  - file: "tests/fixtures/"
    reason: "Test fixtures — not real keys"
```

---

## Contributing

Found a bug? Have a new secret pattern to add? Contributions are welcome.

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add new patterns and scanners.

---

## Legal

VaultSentry is for use on codebases you own or have explicit written authorization to scan. The author is not responsible for misuse.

MIT License — see [LICENSE](LICENSE)

---

## Built by zeroFhacker

Part of the open-source security toolkit at [github.com/zeroFhacker](https://github.com/zeroFhacker)

Also check out:
- [GhostRecon](https://github.com/zeroFhacker/ghostrecon) — Passive OSINT attack surface harvester
- [PromptFuzz](https://github.com/zeroFhacker/promptfuzz) — LLM red-team framework
