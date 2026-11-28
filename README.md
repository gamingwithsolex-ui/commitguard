<div align="center">

<a href="https://github.com/gamingwithsolex-ui/commitguard">
  <img src="assets/banner.svg" alt="CommitGuard — Automated Pre-Commit Security & Context-Aware AI Code Reviewer" width="100%" />
</a>

<br />

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge)](LICENSE)
[![CLI: Typer + Rich](https://img.shields.io/badge/UI-Typer_%2B_Rich-06B6D4?style=for-the-badge)](https://github.com/fastapi/typer)
[![Pass 1: Offline](https://img.shields.io/badge/Pass_1-Offline_%3C50ms-22C55E?style=for-the-badge)](#-pass-1--offline-secret--entropy-engine)
[![AI: Gemini | OpenAI | Ollama](https://img.shields.io/badge/Pass_2-Gemini_%7C_OpenAI_%7C_Ollama-6366F1?style=for-the-badge)](#-pass-2--context-aware-ai-reviewer)

<p>
  <a href="#-why-commitguard">Why CommitGuard</a> &bull;
  <a href="#-terminal-preview">Preview</a> &bull;
  <a href="#-quickstart">Quickstart</a> &bull;
  <a href="#-architecture-pipeline">Architecture</a> &bull;
  <a href="#-detection-capabilities">Detection Engine</a> &bull;
  <a href="#-configuration-reference">Config</a> &bull;
  <a href="#-cli--environment-reference">CLI</a> &bull;
  <a href="#-emergency-bypass">Bypass</a>
</p>

</div>

---

## ⚡ Why CommitGuard?

Most security checks run **too late**—after secrets are already baked into Git history or broken logic hits a pull request. CommitGuard puts a zero-friction, two-stage security gate directly inside `git commit`:

* **Zero-Latency Credential Firewall (`<50ms` Offline):** Pass 1 scans staged additions locally using precompiled vendor patterns, credential heuristics, and Shannon entropy *before* any external network call is made.
* **Privacy-First Diff Sanitization:** Before Pass 2 sends a diff to an LLM, CommitGuard strips ignored paths (`.lock`, `tests/**`, assets), redacts residual tokens with `[REDACTED]`, and caps payload size.
* **Context-Aware Code Review (Cloud or 100% Local):** Evaluate staged diffs against your team's `.commitguard.yaml` rules via **Google Gemini**, **OpenAI-compatible APIs**, or **local Ollama** for completely air-gapped workflows.

| Capability | Standard Linters (`flake8`/`eslint`) | Regex-Only Pre-Commit Hooks | Cloud PR Review Bots | **CommitGuard** |
| :--- | :---: | :---: | :---: | :---: |
| Stops AWS/Stripe/OpenAI/GitHub keys pre-commit | ❌ | ⚠️ Patterns only | ❌ Runs *after* push | ✅ **Patterns + Entropy (`<50ms`)** |
| Catches SQLi, XSS, race & logic bugs in diffs | ❌ | ❌ | ⚠️ Post-commit only | ✅ **Context-aware Pass 2 AI** |
| Enforces natural-language team rules (`.commitguard.yaml`) | ❌ | ❌ | ⚠️ Generic defaults | ✅ **Custom YAML rule list** |
| Sanitizes secrets before calling external LLMs | — | — | ❌ Full repo access | ✅ **Redacted staged diff only** |
| Supports 100% offline / air-gapped review | ✅ | ✅ | ❌ | ✅ **Pass 1 + Local Ollama** |

---

## 🖥️ Terminal Preview

CommitGuard inspects **only staged additions** (`git diff --cached --unified=3`), automatically skipping deleted files and binary assets, and renders structured Rich diagnostics:

### Pass 1 — Instant Secret & Entropy Blocker (Offline, `<50ms`)

<div align="center">
  <img src="assets/demo-pass1.svg" alt="CommitGuard Pass 1 Offline Secret Gate Output" width="100%" />
</div>

### Pass 2 — Context-Aware AI Security & Logic Reviewer

<div align="center">
  <img src="assets/demo-pass2.svg" alt="CommitGuard Pass 2 AI Code Review Output" width="100%" />
</div>

<details>
<summary><b>View plain-text staged diff &amp; clean-pass output example</b></summary>

```diff
# Example staged change evaluated by Pass 2 (after removing hardcoded credentials):
+ def get_order(order_id: str):
+     conn = sqlite3.connect("orders.db")
+     return conn.execute(f"SELECT * FROM orders WHERE id = '{order_id}'").fetchall()
```

When both passes succeed cleanly (or only non-blocking `WARNING` / `INFO` suggestions remain below your `severity_threshold`), CommitGuard exits `0`:

```text
╭──────────────────────────── CommitGuard Passed ────────────────────────────╮
│ ✔ All security and AI review checks passed cleanly.                        │
╰────────────────────────────────────────────────────────────────────────────╯
```

</details>

---

## 🚀 Quickstart

### 1. Install CommitGuard

Requires **Python 3.10+** and `git`.

```bash
# Install directly from GitHub
pip install git+https://github.com/gamingwithsolex-ui/commitguard.git

# Or clone and install in editable mode for local development
git clone https://github.com/gamingwithsolex-ui/commitguard.git
cd commitguard
pip install -e .
```

### 2. Initialize Rules & Install the Git Hook

Inside any Git repository:

```bash
# 1. Generate a starter .commitguard.yaml in your repo root
commitguard init

# 2. Install the executable .git/hooks/pre-commit script
commitguard install
```

> [!TIP]
> `commitguard install` writes a cross-platform POSIX `.git/hooks/pre-commit` script with LF line endings and automatic `.venv` detection—so commits work seamlessly from Windows PowerShell, Git Bash, macOS, Linux, and GUI Git clients.

### 3. Configure AI Provider (Optional)

Pass 1 runs automatically with **zero API keys**. To unlock Pass 2 AI code reviews, configure your preferred backend:

```bash
# Option A: Google Gemini (Default)
export GEMINI_API_KEY="your-gemini-api-key"

# Option B: OpenAI (set `provider: openai` in .commitguard.yaml)
export OPENAI_API_KEY="your-openai-api-key"

# Option C: Local Ollama — 100% Offline (set `provider: ollama` in .commitguard.yaml)
ollama pull llama3.2
```

### 4. Stage & Verify Manually

Test CommitGuard on currently staged files before committing:

```bash
git add src/app.py
commitguard check
```

---

## 🏗️ Architecture Pipeline

```mermaid
flowchart TD
    A["git commit / commitguard check"] --> B{"Bypass Flag or<br/>COMMITGUARD_BYPASS=1?"}
    B -- "Yes" --> BYPASS["⚠️ Bypass Notice<br/>Allow Commit (Exit 0)"]
    B -- "No" --> C["Extract Staged Diff<br/>git diff --cached --unified=3<br/>(Ignore deletions & binaries)"]

    subgraph P1["Pass 1 — Offline Secret Gate (<50ms, 0 Network Calls)"]
        direction TB
        D["Tier 1: Vendor & Credential Regexes<br/>(AWS, Stripe, OpenAI, Gemini, GitHub, PEM, .env)"] --> E["Tier 2: Shannon Entropy Engine<br/>(False-positive suppression: UUIDs, SHAs, URIs, code refs)"]
    end

    C --> D
    E --> F{"Secrets Detected?"}
    F -- "Yes" --> G["🚨 Render Masked Secrets Table<br/>Block Commit (Exit 1)"]

    subgraph SAN["Privacy & Payload Firewall"]
        H["Diff Sanitizer Pipeline<br/>Filter ignore globs • Redact literals • Truncate max_diff_lines"]
    end

    F -- "No" --> H

    subgraph P2["Pass 2 — Context-Aware AI Reviewer"]
        I["Send Sanitized Diff + Custom Rules<br/>Gemini | OpenAI | Local Ollama"] --> J{"Finding Severity >=<br/>severity_threshold?"}
    end

    H --> I
    J -- "Yes (e.g. CRITICAL)" --> K["❌ Render Findings + Fix Table<br/>Block Commit (Exit 1)"]
    J -- "No (Clean / Below Threshold)" --> L["✔ Render Pass Panel<br/>Allow Commit (Exit 0)"]

    style P1 fill:#0f1f1a,stroke:#10b981,color:#e2e8f0
    style SAN fill:#0f1b2d,stroke:#06b6d4,color:#e2e8f0
    style P2 fill:#16172b,stroke:#6366f1,color:#e2e8f0
    style G fill:#3b1219,stroke:#f85149,color:#ffdcd7
    style K fill:#3b1219,stroke:#f85149,color:#ffdcd7
    style L fill:#0f291e,stroke:#3fb950,color:#dafbe1
```

---

## 🛡️ Detection Capabilities

### Pass 1 — Offline Secret & Entropy Engine

Every staged addition is evaluated locally using fast substring pre-filters, precompiled vendor signatures, and Shannon entropy scoring (`H = -Σ p · log₂(p)`):

| Category | Pattern / Signal Covered | Noise & False-Positive Suppression |
| :--- | :--- | :--- |
| **Cloud & Payment Keys** | AWS Access Keys (`AKIA`/`ASIA`/`ABIA`/`ACCA`), AWS Secret Access Keys, Stripe Live & Restricted Keys (`sk_live_`, `rk_live_`) | Word-boundary and assignment context validation |
| **AI & Dev Platform Tokens** | OpenAI (`sk-`, `sk-proj-`, `sk-admin-`, `sk-svcacct-`), Google Gemini (`AIzaSy...`), GitHub (`ghp_`, `github_pat_`, `gho_`, `ghs_`, `ghr_`) | Strict token prefix & minimum-length checks |
| **Private Keys & Credentials** | PEM `PRIVATE KEY` headers, `.env`/JSON/YAML `PASSWORD`/`SECRET`/`TOKEN`/`API_KEY`/`DATABASE_URL`, HTTP(S) `user:pass@` URLs, `Bearer` headers | Ignores code lookups (`os.getenv()`, `settings.*`, `process.env.*`), hash keys (`*_hash`, `*_sha256`), and `==` comparisons |
| **Shannon Entropy (`H >= 4.5`)** | High-randomness quoted strings & unquoted credential assignments (`H >= 3.8` for hex secrets in secret-key context) | Automatically suppresses UUIDs, hex commit/SHA digests, SRI hashes, `s3://`/`gs://`/`arn:aws:` URIs, and placeholders (`dummy`, `example`, `changeme`) |

### Pass 2 — Context-Aware AI Reviewer

| Provider | Config Key | Default Model | Auth / Endpoint | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Google Gemini** | `provider: gemini` | `gemini-2.5-flash` | `GEMINI_API_KEY` | Fast, low-latency cloud security + rule checks |
| **OpenAI** | `provider: openai` | `gpt-4o-mini` | `OPENAI_API_KEY` | Teams standardized on OpenAI Chat Completions |
| **Local Ollama** | `provider: ollama` | `llama3.2` | `OLLAMA_HOST` (`http://localhost:11434`) | **100% offline / air-gapped** privacy-first reviews |

Pass 2 classifies every finding by severity (`CRITICAL`, `WARNING`, `INFO`) and category (`SECURITY`, `BUG`, `STYLE`, `RULE_VIOLATION`), attaching an actionable `suggested_fix`. Only findings **at or above** `review.severity_threshold` (default: `CRITICAL`) block the commit.

> [!NOTE]
> If `GEMINI_API_KEY` / `OPENAI_API_KEY` is unset (or `COMMITGUARD_OFFLINE=1` is active without mock overrides), CommitGuard gracefully runs Pass 1 offline secret checks and skips Pass 2 without stalling your commit.

---

## ⚙️ Configuration Reference

Running `commitguard init` creates `.commitguard.yaml` in your repository root (when omitted, CommitGuard also falls back to built-in zero-config defaults):

```yaml
# CommitGuard Configuration (.commitguard.yaml)
# Automated Pre-Commit Security & Context-Aware AI Code Reviewer

review:
  # Minimum severity level to block commits (CRITICAL, WARNING, INFO)
  severity_threshold: CRITICAL
  # Maximum diff lines sent to AI reviewer before truncation
  max_diff_lines: 800
  # Custom review rules for AI Pass 2
  rules:
    - "Flag SQL injection and unparameterized database queries"
    - "Flag missing error handling, bare except blocks, and unhandled promises"
    - "Flag potential XSS vulnerabilities and unsanitized user inputs"
    - "Flag resource leaks, unclosed connections, and unclosed file handles"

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

ai:
  # Provider: gemini, openai, or ollama
  provider: gemini
  # Model name (default: gemini-2.5-flash for gemini, gpt-4o-mini for openai, llama3.2 for ollama)
  # model: gemini-2.5-flash
  temperature: 0.1
  timeout: 30.0

secrets:
  # Shannon entropy threshold for high-entropy secret detection
  entropy_threshold: 4.5
```

<details>
<summary><b>Recipe: 100% Offline Air-Gapped Preset (Ollama) &amp; Strict Mode</b></summary>

```yaml
review:
  severity_threshold: WARNING   # Block on WARNING and CRITICAL issues
  max_diff_lines: 1200
  rules:
    - "Flag SQL injection, command injection (shell=True), and unsafe deserialization"
    - "Enforce explicit exception handling and typed public functions"

ai:
  provider: ollama
  model: llama3.2
  temperature: 0.0
  timeout: 45.0

secrets:
  entropy_threshold: 4.2        # Tighter entropy gate for high-security repos
```

</details>

---

## 🔧 CLI & Environment Reference

| Command / Option | Description |
| :--- | :--- |
| `commitguard --version` / `-v` | Print installed CommitGuard version and exit. |
| `commitguard init [--force \| -f] [--config \| -c PATH]` | Generate a starter `.commitguard.yaml` (supports custom paths and `--force` overwrite). |
| `commitguard install [--git-dir PATH]` | Write executable `.git/hooks/pre-commit` (auto-detects `.git` dirs, worktrees, and submodules). |
| `commitguard check [--bypass \| -b] [--config \| -c PATH]` | Run Pass 1 + Pass 2 manually on staged files (`git diff --cached --unified=3`). |

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | — | API key for `provider: gemini`. |
| `OPENAI_API_KEY` | — | API key for `provider: openai`. |
| `OLLAMA_HOST` | `http://localhost:11434` | Custom host/port for local or LAN `ollama` server. |
| `COMMITGUARD_OFFLINE` | `0` | Set to `1` to enforce Pass 1 offline scanning only and skip AI network calls. |
| `COMMITGUARD_BYPASS` | `0` | Set to `1` to temporarily bypass all checks during hook execution. |

---

## 🚨 Emergency Bypass

> [!CAUTION]
> Bypassing CommitGuard skips both secret scanning and AI security checks. Only use emergency bypasses when shipping verified hotfixes under time pressure.

1. **Standard Git Hook Skip:**
   ```bash
   git commit --no-verify -m "hotfix: emergency rollback"
   ```
2. **Environment Variable Override:**
   ```bash
   COMMITGUARD_BYPASS=1 git commit -m "hotfix: emergency config"
   ```
3. **Manual CLI Bypass:**
   ```bash
   commitguard check --bypass
   ```

---

## 📦 Project Structure & Development

<details>
<summary><b>Explore repository layout &amp; test commands (460 pytest tests)</b></summary>

```text
commitguard/
├── assets/                     # README banner and Rich SVG terminal captures
├── src/commitguard/
│   ├── cli.py                  # Typer CLI entrypoints (init, install, check)
│   ├── config.py               # Pydantic v2 .commitguard.yaml schema & defaults
│   ├── hook.py                 # Cross-platform .git/hooks/pre-commit installer
│   ├── models.py               # Severity, FindingCategory, DiffChunk & Finding models
│   ├── core/
│   │   ├── git.py              # Raw staged unified diff extraction & C-escape path parser
│   │   ├── entropy.py          # Shannon entropy & benign-literal suppression
│   │   ├── scanner.py          # Pass 1 offline regex + entropy secret engine
│   │   ├── sanitizer.py        # Ignore-glob filter, secret redaction & line truncation
│   │   └── reviewer.py         # Pass 2 AI review orchestrator
│   ├── providers/              # Gemini, OpenAI, and local Ollama HTTPX clients
│   └── ui/console.py           # Rich severity badges, tables, and status panels
└── tests/                      # Unit & E2E suites (460 tests via pytest)
```

Run the full test suite locally:

```bash
pip install -e ".[dev]"
pytest
```

</details>

---

## 🤝 Contributing & License

Contributions, bug reports, and new secret-detector PRs are always welcome!

1. Fork the repository and create a branch (`git checkout -b feat/your-feature`).
2. Install dev dependencies (`pip install -e ".[dev]"`), add tests under `tests/`, and verify `pytest` passes.
3. Open a Pull Request describing your changes.

Licensed under the [MIT License](LICENSE).
