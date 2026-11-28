<div align="center">

# 🛡️ CommitGuard

**Automated Pre-Commit Security & Context-Aware AI Code Reviewer**

*Prevent leaked credentials and catch critical logic bugs before code leaves your machine.*

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![Code Style: Black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

</div>

---

## 💡 The Problem & The Solution

* **Accidental Credential Leaks Are Costly:** Pushing an AWS key, Stripe token, or private key triggers immediate revocation workflows, exposed infrastructure, and potential security breaches. CommitGuard runs an offline (<50ms) regex and Shannon entropy scanner on staged changes before any git commit is permitted.
* **Context-Free Linters Miss Logic Bugs:** Traditional linters check formatting and AST rules but cannot evaluate application semantics, SQL/XSS injection vulnerabilities, or business rule violations. CommitGuard’s context-aware AI Pass evaluates staged additions against your team's specific rules.
* **Developer Friction Kills Adoption:** Slow pre-commit hooks disrupt developer flow. CommitGuard operates completely offline for credential checks, sanitizes diffs, and offers instant zero-config bypasses for emergencies.

---

## 🖥️ Terminal Output Preview

```text
$ git commit -m "Add customer payment processor"

 commitguard  v0.1.0 

🚨 Pass 1: Leaked Secrets Detected (Commit Blocked)
┌──────────────────┬──────┬─────────────────┬──────────────────────────────┐
│ File             │ Line │ Secret Type     │ Masked Preview               │
├──────────────────┼──────┼─────────────────┼──────────────────────────────┤
│ payments/gate.py │   42 │ AWS Access Key  │ AKIA...MPLE                  │
│ payments/gate.py │   43 │ Stripe Live Key │ sk_live_...9a2f              │
└──────────────────┴──────┴─────────────────┴──────────────────────────────┘

🤖 Pass 2: AI Code Review Findings
┌──────────┬──────────┬──────────────────┬──────────────────────────────────────────────────────────────┐
│ Severity │ Category │ Location         │ Finding & Suggested Fix                                      │
├──────────┼──────────┼──────────────────┼──────────────────────────────────────────────────────────────┤
│ CRITICAL │ SECURITY │ payments/gate.py │ SQL Injection: raw query string formatting with f-string     │
│          │          │                  │ Fix: Use parameterized query cursor.execute(sql, (user_id,)) │
│ WARNING  │ BUG      │ payments/gate.py │ Unhandled StripeError exception in payment webhook handler   │
│          │          │                  │ Fix: Add except stripe.error.StripeError block with retry    │
└──────────┴──────────┴──────────────────┴──────────────────────────────────────────────────────────────┘

╭────────────────────────────── Commit Blocked by CommitGuard ──────────────────────────────╮
│ ✖ Found 1 critical issue(s) meeting or exceeding severity threshold CRITICAL.             │
│ Please resolve the critical issues before committing.                                     │
│ To bypass checks in an emergency, use: git commit --no-verify or commitguard check --bypass│
╰───────────────────────────────────────────────────────────────────────────────────────────╯
```

---

## 🚀 Quickstart Guide

### 1. Installation

Install CommitGuard via `pip`:

```bash
pip install commitguard
# Or install locally in editable mode:
pip install -e .
```

### 2. Initialize Configuration

Generate a starter `.commitguard.yaml` configuration file in your repository root:

```bash
commitguard init
```

### 3. Install Git Pre-Commit Hook

Install the automated pre-commit hook into `.git/hooks/pre-commit`:

```bash
commitguard install
```

Now, every `git commit` automatically triggers CommitGuard!

### 4. Run Manual Check

Run a manual scan on currently staged files anytime during development:

```bash
git add app.py
commitguard check
```

---

## ⚙️ Configuration Reference

CommitGuard reads `.commitguard.yaml` from your repository root. Below is a comprehensive configuration example showing how to switch between **Google Gemini**, **OpenAI-compatible APIs**, or **Local Ollama** (100% offline):

```yaml
# .commitguard.yaml - CommitGuard Configuration

review:
  # Minimum severity level to block commits (CRITICAL, WARNING, INFO)
  severity_threshold: CRITICAL

  # Maximum number of diff lines sent to AI reviewer before safe truncation
  max_diff_lines: 800

  # Custom review rules evaluated during Pass 2
  rules:
    - "Flag SQL injection and unparameterized database queries"
    - "Flag missing error handling, bare except blocks, and unhandled promises"
    - "Flag potential XSS vulnerabilities and unsanitized user inputs"
    - "Flag resource leaks, unclosed connections, and unclosed file handles"

# Ignored paths and glob patterns (skipped from diff review)
ignore:
  - "tests/**"
  - "test/**"
  - "*_test.py"
  - "test_*.py"
  - "*.lock"
  - "package-lock.json"
  - "poetry.lock"
  - "yarn.lock"
  - "docs/**"
  - "*.md"
  - "*.png"
  - "*.jpg"
  - "*.svg"

# AI Reviewer Settings (Pass 2)
ai:
  # Provider options: gemini, openai, ollama
  provider: gemini
  # Model name (defaults: gemini-2.5-flash, gpt-4o-mini, llama3.2)
  model: gemini-2.5-flash
  temperature: 0.1
  timeout: 30.0

# Secret Scanner Settings (Pass 1)
secrets:
  # Shannon entropy threshold for high-entropy token detection
  entropy_threshold: 4.5
```

### Switching LLM Providers

* **Google Gemini (Default):**
  ```bash
  export GEMINI_API_KEY="your-gemini-api-key"
  ```
* **OpenAI / Compatible API:**
  Set `provider: openai` in `.commitguard.yaml` and export your key:
  ```bash
  export OPENAI_API_KEY="your-openai-api-key"
  ```
* **Local Ollama (100% Offline):**
  Set `provider: ollama` in `.commitguard.yaml`. CommitGuard automatically connects to `http://localhost:11434` without sending diffs over the internet:
  ```yaml
  ai:
    provider: ollama
    model: llama3.2
  ```

---

## 🚨 Emergency Bypass

If you need to bypass CommitGuard for emergency hotfixes, use any of the following standard options:

1. **Git Flag:**
   ```bash
   git commit --no-verify -m "Emergency hotfix"
   ```
2. **CLI Bypass Flag:**
   ```bash
   commitguard check --bypass
   ```
3. **Environment Variable:**
   ```bash
   export COMMITGUARD_BYPASS=1
   git commit -m "Emergency release"
   ```

---

## 🏗️ Architecture Flow

```mermaid
flowchart TD
    A["git commit"] --> B["Extract Staged Unified Diff"]
    B --> C["Pass 1: Offline Secret & Entropy Scanner (<50ms)"]
    C --> D{"Leaked Secrets Found?"}
    D -- "Yes" --> E["🚨 Render Leaked Secrets Table<br/>Block Commit (Exit 1)"]
    D -- "No" --> F["Diff Sanitizer Pipeline<br/>(Redact tokens, filter ignored files, truncate)"]
    F --> G["Pass 2: Context-Aware AI Reviewer<br/>(Gemini / OpenAI / Local Ollama)"]
    G --> H{"Severity >= Threshold?"}
    H -- "Yes (CRITICAL)" --> I["❌ Render AI Findings Table<br/>Block Commit (Exit 1)"]
    H -- "No (Clean / Warnings)" --> J["✔ Pass Review<br/>Allow Commit (Exit 0)"]
```

---

## 🤝 Contributing

Contributions are welcome! Please open an issue or pull request on GitHub:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Run tests (`pytest`)
4. Commit your changes (`git commit -m 'Add amazing feature'`)
5. Push to the branch (`git push origin feature/amazing-feature`)
6. Open a Pull Request

---

## 📄 License

This project is licensed under the terms of the [MIT License](LICENSE).
