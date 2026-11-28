# E2E Test Infra: CommitGuard

## Test Philosophy
- Opaque-box, requirement-driven. Tests verify external behavior, CLI exit codes, and output contracts without depending on internal private implementation details.
- Methodology: Category-Partition + Boundary Value Analysis (BVA) + Pairwise Combinatorial Testing + Real-World Workload Testing across 4 distinct Tiers.
- 100% Offline: Zero external network dependency. LLMs are mocked at the HTTP/provider level or via standard test environment variables.

## Feature Inventory & Test Coverage Matrix
| # | Feature | Source (Requirement) | Tier 1 (Min 5) | Tier 2 (Min 5) | Tier 3 (Pairwise) | Tier 4 (Scenario) |
|---|---------|----------------------|:--------------:|:--------------:|:-----------------:|:-----------------:|
| 1 | Modern Packaging (`pyproject.toml`) | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ | ✓ |
| 2 | Starter Config Generation (`commitguard init`) | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ | ✓ |
| 3 | Pre-Commit Hook Installer (`commitguard install`) | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ | ✓ |
| 4 | Configuration Schema & Loader | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ | ✓ |
| 5 | Bypass Support (`--bypass`, env, `--no-verify`) | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ | ✓ |
| 6 | Staged-Only Diff Extraction | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ | ✓ |
| 7 | Staged Line Number Tracking | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ | ✓ |
| 8 | High-Precision Secret Regex Detection | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ | ✓ |
| 9 | Shannon Entropy Engine | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ | ✓ |
| 10 | High Performance Offline Scanner (<50ms) | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ | ✓ |
| 11 | Safe Secret Masking & Commit Blocking | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ | ✓ |
| 12 | Diff Sanitization Pipeline | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ | ✓ |
| 13 | Multi-Provider LLM Abstraction | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ | ✓ |
| 14 | Structured Review Output Schema | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ | ✓ |
| 15 | Rich UI Terminal Review & Action Panel | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ | ✓ |
| 16 | Severity-Based Commit Blocking | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ | ✓ |
| 17 | 100% Offline Pytest Mocking | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ | ✓ |
| 18 | Developer Documentation (`README.md`) | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ | ✓ |
| 19 | MIT License | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ | ✓ |
| 20 | Git Repo Initialization & Hook Verification | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ | ✓ |
| 21 | GitHub Repository Publish | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ | ✓ |

## Test Architecture
- **Runner**: `pytest` executing against `tests/e2e/`.
- **Command**: `pytest tests/e2e/ -v`
- **Pass/Fail Semantics**: Exit code 0 indicates all tests pass. Any assertion error or unexpected exception fails the suite.
- **Directory Layout**:
  ```
  commitguard/
  ├── tests/
  │   └── e2e/
  │       ├── __init__.py
  │       ├── conftest.py                   # Shared fixtures (temp git repos, CLI runner, LLM mock helpers)
  │       ├── test_tier1_features.py        # Tier 1: Feature Coverage (happy path, equivalence classes)
  │       ├── test_tier2_boundaries.py      # Tier 2: Boundary & Corner Cases (empty, huge, binary, thresholds)
  │       ├── test_tier3_combinations.py    # Tier 3: Cross-Feature Combinations (pairwise interactions)
  │       └── test_tier4_scenarios.py       # Tier 4: Real-World Application Workflows (end-to-end git cycles)
  ```

## Real-World Application Scenarios (Tier 4)
| # | Scenario | Features Exercised | Complexity |
|---|----------|--------------------|------------|
| 1 | Standard Developer Workflow: Init -> Stage Clean Code -> Hook Runs -> Commit Allowed | F2, F3, F4, F6, F7, F15, F20 | High |
| 2 | Accidental Secret Leakage: Stage AWS/Stripe Keys -> Hook Blocks -> Developer Unstages / Fixes -> Allowed | F6, F8, F9, F10, F11, F20 | High |
| 3 | AI Code Review Finding Blocks Commit: Stage SQL Injection -> AI returns CRITICAL -> Blocked -> Fix -> Allowed | F4, F6, F13, F14, F15, F16, F17 | High |
| 4 | Emergency Bypass: Staged Secret/Flagged diff -> Commit with `--bypass` or `git commit --no-verify` -> Succeeded | F5, F6, F8, F11, F20 | Medium |
| 5 | Multi-File Complex Commit: Clean files, modified files, deleted files, binary images, custom config rules | F4, F6, F7, F12, F14, F16 | High |
| 6 | Multi-Provider Configuration Switch: Switching from Gemini to OpenAI/Ollama in `.commitguard.yaml` | F2, F4, F13, F14, F17 | Medium |

## Coverage Thresholds
- **Tier 1 (Feature Coverage)**: ≥5 test cases per feature (21 features × 5 = ≥105 tests).
- **Tier 2 (Boundary & Corner Cases)**: ≥5 boundary/edge test cases per feature area (≥105 tests).
- **Tier 3 (Cross-Feature Combinations)**: ≥21 pairwise feature interaction test cases.
- **Tier 4 (Real-World Scenarios)**: ≥6 comprehensive end-to-end git repository workflow scenarios.
- **Total Minimum Target**: ≥237 tests.
