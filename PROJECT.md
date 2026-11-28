# Project: CommitGuard — Automated Pre-Commit Security & Context-Aware AI Code Reviewer

## Architecture
CommitGuard is a cross-platform pre-commit security and context-aware code review CLI tool written in Python. It operates in two sequential passes:
1. **Pass 1: Offline Security & Secret Scanner (<50ms)**
   - Extracts staged changes using `git -c core.quotepath=false diff --cached --unified=3 --no-color`.
   - Strips deleted files and binary assets. Maps diff hunk additions (`+`) to exact line numbers in staged files.
   - Evaluates changes against 8 high-precision vendor credential regexes (AWS, Stripe, OpenAI, Gemini, GitHub tokens, Private keys, `.env` credentials).
   - Computes Shannon entropy on high-entropy string tokens with UUID, hash, and placeholder suppression.
   - If a secret is detected: renders a Rich alert table with exact filenames, line numbers, and masked previews (`AKIA...MPLE`), immediately exiting with code 1 and aborting before any network request.
2. **Pass 2: Context-Aware AI Reviewer**
   - Sanitizes staged diff (redacts any tokens, credentials, or high-entropy strings; filters ignored files; truncates at `max_diff_lines`).
   - Dispatches sanitized diff to configurable LLM backend (Gemini REST via GEMINI_API_KEY, OpenAI-compatible APIs, or local Ollama).
   - Enforces structured JSON output via Pydantic schema (`ReviewResult`, `ReviewFinding`: file, line, severity, category, message, suggested_fix).
   - Renders findings using Rich tables and severity badges.
   - Blocks commit (exit code 1) ONLY on findings meeting or exceeding `severity_threshold` (default: CRITICAL).
3. **CLI & Git Integration**
   - Commands: `commitguard init` (generates `.commitguard.yaml`), `commitguard install` (installs `.git/hooks/pre-commit`), `commitguard check` (executes scan).
   - Cross-platform hook script executing in Git's MSYS2 POSIX shell and standard Unix shells, with fallbacks to virtual environment executables.
   - Pre-commit bypass via `--bypass`, `COMMITGUARD_BYPASS=1`, and native `git commit --no-verify`.
4. **Packaging & GitHub Release**
   - Packaged cleanly with `pyproject.toml` (hatchling backend), installable via `pip install -e .`.
   - Comprehensive `README.md` with badges, ASCII mockup, architecture flowchart (Mermaid.js), config reference, and MIT license.
   - Local git repository initialized, committed, and pushed to GitHub via `gh repo create commitguard --public --source=. --remote=origin --push`.

---

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | Modern Packaging (`pyproject.toml`) | Installable via `pip install -e .` using hatchling backend | M1 | ORIGINAL_REQUEST §R4 |
| 2 | Starter Config Generation (`commitguard init`) | Generates starter `.commitguard.yaml` with documented settings | M1 | ORIGINAL_REQUEST §R1 |
| 3 | Pre-Commit Hook Installer (`commitguard install`) | Writes cross-platform executable `.git/hooks/pre-commit` | M1 | ORIGINAL_REQUEST §R1 |
| 4 | Configuration Schema & Loader | Pydantic v2 configuration with defaults, rules, ignore paths, AI settings | M1 | ORIGINAL_REQUEST §R1 |
| 5 | Bypass Support | Supports `--bypass`, `COMMITGUARD_BYPASS=1`, and `git commit --no-verify` | M1 | ORIGINAL_REQUEST §R1 |
| 6 | Staged-Only Diff Extraction | `git diff --cached --unified=3` ignoring deleted files & binary assets | M2 | ORIGINAL_REQUEST §R2 |
| 7 | Staged Line Number Tracking | Parses diff hunk headers `@@ ... @@` to map added lines to staged line numbers | M2 | ORIGINAL_REQUEST §R2 |
| 8 | High-Precision Secret Regex Detection | Detects AWS, Stripe, OpenAI, Gemini, GitHub, Private keys, `.env` | M2 | ORIGINAL_REQUEST §R2 |
| 9 | Shannon Entropy Calculation Engine | Fast Shannon entropy with UUID/hash/placeholder suppression | M2 | ORIGINAL_REQUEST §R2 |
| 10 | High Performance Offline Scanner | Entire Pass 1 scan executes in <50ms (benchmark ~22ms for 1,000 lines) | M2 | ORIGINAL_REQUEST §R2 |
| 11 | Safe Secret Masking & Commit Blocking | Formats masked previews, prints Rich alert table, exits with code 1 | M2 | ORIGINAL_REQUEST §R2 |
| 12 | Diff Sanitization Pipeline | Neutralizes credentials/tokens and truncates diffs before network calls | M3 | ORIGINAL_REQUEST §R3 |
| 13 | Multi-Provider LLM Abstraction | Gemini REST (GEMINI_API_KEY), OpenAI API, Ollama via pure-Python httpx | M3 | ORIGINAL_REQUEST §R3 |
| 14 | Structured Review Output Schema | Pydantic v2 `ReviewResult` with severity (CRITICAL, WARNING, INFO), fixes | M3 | ORIGINAL_REQUEST §R3 |
| 15 | Rich UI Terminal Review & Action Panel | Renders formatted findings table, severity badges, and blocking panel | M3 | ORIGINAL_REQUEST §R3 |
| 16 | Severity-Based Commit Blocking | Blocks commits on CRITICAL issues; allows WARNING/INFO through | M3 | ORIGINAL_REQUEST §R3 |
| 17 | 100% Offline Pytest Mocking | Unit test fixtures mock all external LLM network requests | M3 | ORIGINAL_REQUEST §R3 |
| 18 | Developer Documentation (`README.md`) | Header, badges, problem/solution, ASCII mockup, quickstart, config, Mermaid.js | M4 | ORIGINAL_REQUEST §R4 |
| 19 | MIT License | Standard MIT license file | M4 | ORIGINAL_REQUEST §R4 |
| 20 | Git Repo Initialization & Hook Verification | Local repo initialization, local user config, hook verification | M4 | ORIGINAL_REQUEST §R4 |
| 21 | GitHub Repository Publish | Pushes public repo via `gh repo create commitguard --public --source=. --remote=origin --push` | M4 | ORIGINAL_REQUEST §R4 |
| 22 | Comprehensive E2E Testing (Tiers 1-4) | Opaque-box test suite verifying all features end-to-end | M5 | Acceptance Criteria |
| 23 | Adversarial Coverage Hardening (Tier 5) | White-box stress testing, edge-case probing, and coverage hardening | M5 | Acceptance Criteria |

---

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | CLI Core, Config & Hook Installer | Packaging (`pyproject.toml`), Typer/Rich CLI, config schema (`.commitguard.yaml`), `init`, `install`, hook script, bypass | none | PLANNED |
| M2 | Staged Diff Scanner & Secret Detection | Staged diff extraction, hunk line tracking, regexes, Shannon entropy engine, masking, offline blocking | M1 | PLANNED |
| M3 | Context-Aware AI Reviewer & LLM Engine | Diff sanitizer, multi-provider LLM abstraction (Gemini, OpenAI, Ollama), structured output, Rich table, commit blocking, offline mocks | M1, M2 | PLANNED |
| M4 | Documentation & GitHub Release | Developer `README.md`, MIT license, Git repo setup, hook test, `gh repo create` and push | M1, M2, M3 | PLANNED |
| M5 | Final E2E Test Suite & Adversarial Hardening | 100% pass on E2E test suite (Tiers 1-4) published by E2E track + Tier 5 adversarial hardening | M1, M2, M3, M4 | PLANNED |

---

## Interface Contracts

### M1 ↔ M2: CLI & Diff Scanner
```python
class DiffChunk:
    file_path: str
    added_lines: List[Tuple[int, str]]  # (staged_line_number, line_content)
    is_binary: bool
    is_deleted: bool

def get_staged_diff(cwd: Optional[Path] = None) -> List[DiffChunk]:
    """Extracts and parses git -c core.quotepath=false diff --cached --unified=3."""
    ...

class SecretFinding:
    file: str
    line: int
    secret_type: str
    masked_value: str
    raw_match: str

def scan_secrets(chunks: List[DiffChunk], config: SecretsConfig) -> List[SecretFinding]:
    """Pass 1: Scans staged additions for regex patterns and high entropy."""
    ...
```

### M1/M2 ↔ M3: Scanner & AI Reviewer
```python
def sanitize_diff(diff_text: str, config: CommitGuardConfig) -> str:
    """Neutralizes secrets, redacts tokens, filters ignored files, and truncates."""
    ...

class ReviewFinding(BaseModel):
    file: str
    line: int
    severity: Severity  # CRITICAL, WARNING, INFO
    category: FindingCategory  # SECURITY, BUG, STYLE, RULE_VIOLATION
    message: str
    suggested_fix: str

class ReviewResult(BaseModel):
    summary: str
    findings: List[ReviewFinding]

class BaseLLMProvider(ABC):
    @abstractmethod
    def review(self, sanitized_diff: str, config: CommitGuardConfig) -> ReviewResult:
        ...
```

### M1/M2/M3 ↔ CLI Pipeline (`commitguard check`)
```python
def run_check(bypass: bool = False, config_path: Optional[Path] = None) -> int:
    """
    Executes full check pipeline:
    1. Check bypass flag or COMMITGUARD_BYPASS env var -> if set, exit 0.
    2. Check git repo work tree -> if not in git repo, exit with error message.
    3. Pass 1: Extract staged diff. If no staged changes -> print message, exit 0.
    4. Run scan_secrets. If secret findings exist -> render Rich alert table, exit 1 immediately.
    5. Pass 2: Sanitize diff. Call AI reviewer.
    6. Render findings Rich table.
    7. If any finding severity >= config.review.severity_threshold -> render blocking panel, exit 1.
    8. Else render green pass panel, exit 0.
    """
    ...
```

---

## Code Layout
```
commitguard/
├── .commitguard.yaml                # Starter configuration
├── .gitignore                       # Python & Git exclusions (.venv, __pycache__, .pytest_cache)
├── LICENSE                          # MIT License
├── README.md                        # Full developer documentation
├── pyproject.toml                   # Hatchling packaging and CLI entrypoint
├── src/
│   └── commitguard/
│       ├── __init__.py              # Package version & metadata
│       ├── cli.py                   # Typer CLI application (init, install, check)
│       ├── config.py                # Configuration loader and schema (.commitguard.yaml)
│       ├── hook.py                  # Pre-commit hook generator & installer
│       ├── models.py                # Pydantic models (Severity, ReviewFinding, ReviewResult, SecretFinding)
│       ├── core/
│       │   ├── __init__.py
│       │   ├── git.py               # Subprocess git wrapper & diff parser
│       │   ├── scanner.py           # Pass 1: Offline regex + Shannon entropy scanner
│       │   ├── entropy.py           # Shannon entropy calculation & token evaluation
│       │   ├── sanitizer.py         # Diff sanitization & credential redaction
│       │   └── reviewer.py          # Pass 2: AI Reviewer orchestrator
│       ├── providers/
│       │   ├── __init__.py
│       │   ├── base.py              # BaseLLMProvider abstract class
│       │   ├── gemini.py            # GeminiProvider (httpx REST API)
│       │   ├── openai.py            # OpenAIProvider (httpx REST API)
│       │   └── ollama.py            # OllamaProvider (httpx REST API)
│       └── ui/
│           ├── __init__.py
│           └── console.py           # Rich formatting, tables, panels, badges
└── tests/
    ├── __init__.py
    ├── conftest.py                  # Shared pytest fixtures and LLM mocks
    ├── test_cli.py                  # CLI command tests (init, install, check, --bypass)
    ├── test_config.py               # Config loading & validation tests
    ├── test_diff_parser.py          # Diff extraction & hunk line mapping tests
    ├── test_secret_scanner.py       # Pass 1 regex & Shannon entropy tests
    ├── test_sanitizer.py            # Diff sanitization tests
    └── test_ai_reviewer.py          # Pass 2 multi-provider review & mock tests
```
