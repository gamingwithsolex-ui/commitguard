# Changelog

## 2026-11-24
- Created pyproject.toml, .gitignore, README.md, LICENSE: Initial project setup and packaging configuration for CommitGuard.
- Created src/commitguard/__init__.py: Package initialization and version definition (0.1.0).
- Created src/commitguard/models.py: Severity, FindingCategory enums and ReviewFinding, ReviewResult, SecretFinding, DiffChunk models.
- Created src/commitguard/config.py: Pydantic v2 configuration schema, zero-config loader, normalization, and YAML generator.
- Created src/commitguard/hook.py: Cross-platform pre-commit hook generator and installer with GitHookError.
- Created src/commitguard/ui/console.py, src/commitguard/ui/__init__.py: Rich console badges, tables, panels, and bypass styling.
- Created src/commitguard/cli.py: Typer CLI with init, install, and check commands.
- Created tests/__init__.py, tests/conftest.py, tests/test_config.py, tests/test_cli.py: Complete unit tests for config, models, hook, and CLI.
- Created src/commitguard/__main__.py: Added module execution entrypoint for `python -m commitguard`.
- Updated src/commitguard/models.py: Hardened `Severity` comparison operators to strip/uppercase strings and raise `TypeError` on invalid strings.
- Updated src/commitguard/config.py: Fixed `CommitGuardConfig.load()` falsy non-mapping YAML handling and added numeric boundary/boolean validation.
- Updated src/commitguard/hook.py: Hardened `find_git_dir()` `.git` `gitdir:` validation, `install_hook()` directory checks and `OSError` wrapping.
- Updated src/commitguard/cli.py: Added nested parent directory creation and `OSError` handling in `init`, plus `is_dir()` and repo-root config fallback in `check`.
- Updated tests/test_cli.py, tests/test_config.py; deleted stray tests/hooks/pre-commit: Added unit tests for module execution, severity comparisons, config validation, hook hardening, and CLI edge cases.
- Updated tests/e2e/conftest.py, tests/e2e/test_tier1_features.py, tests/e2e/test_tier2_boundaries.py, tests/e2e/test_tier3_combinations.py, tests/e2e/test_tier4_scenarios.py: Remediated E2E test suite to remove CliRunner cwd crashes, permissive exit code checks, zero-assertion Rich UI tests, provider contract mismatches, and tautological/mocked tests.

## 2026-11-25
- Created src/commitguard/core/__init__.py, src/commitguard/core/git.py: Implemented staged-only unified diff extraction (`get_staged_diff`, `parse_unified_diff`) with hunk line tracking and binary/deletion handling.
- Created src/commitguard/core/entropy.py: Implemented Shannon entropy calculation (`calculate_shannon_entropy`, `calculate_entropy`) and UUID/hash/placeholder suppression (`is_high_entropy`).
- Created src/commitguard/core/scanner.py: Implemented Pass 1 offline secret scanner (`scan_secrets`, `mask_secret`) with 8 precompiled vendor/credential regexes and entropy detection (<50ms for 1,000 lines).
- Updated src/commitguard/cli.py: Integrated Pass 1 staged diff extraction, secret scanning, Rich alert rendering, and exit code 1 blocking into `commitguard check`.
- Created tests/test_diff_parser.py, tests/test_secret_scanner.py; updated tests/test_cli.py: Added comprehensive unit, integration, and <50ms performance benchmark tests for M2.

- Updated tests/e2e/conftest.py, tests/e2e/test_tier1_features.py, tests/e2e/test_tier2_boundaries.py, tests/e2e/test_tier3_combinations.py, tests/e2e/test_tier4_scenarios.py: Applied Challenger R2b harness hardening fixes (venv PATH injection and git config isolation in fixtures, autouse COMMITGUARD_BYPASS cleanup, REPO_ROOT-anchored paths, strict diff chunk and merge commit assertions, and secret-block output check).

## 2026-11-28
- Created assets/banner.svg, assets/demo-pass1.svg, assets/demo-pass2.svg; updated README.md: Upgraded documentation with custom vector hero banner, authentic Rich terminal SVGs, feature matrix, accurate CLI/provider/detector reference tables, and styled Mermaid pipeline.

## 2026-11-26
- Updated tests/test_sanitizer.py, tests/test_secret_scanner.py, tests/e2e/test_tier1_features.py, tests/e2e/test_tier2_boundaries.py, tests/e2e/test_tier3_combinations.py, tests/e2e/test_tier4_scenarios.py: Concatenated synthetic Stripe test tokens to prevent GitHub Push Protection blocks while preserving full regex test coverage.
- Created src/commitguard/core/sanitizer.py: Implemented diff sanitization pipeline with secret/entropy redaction, glob pattern ignore filtering, and diff line truncation.
- Created src/commitguard/providers/base.py, gemini.py, openai.py, ollama.py: Implemented multi-provider LLM review abstraction with Gemini REST, OpenAI Chat Completions, and local Ollama.
- Created src/commitguard/core/reviewer.py: Implemented Pass 2 AI Reviewer orchestrator and provider factory.
- Created src/commitguard/git_utils.py, src/commitguard/scanner_secrets.py, src/commitguard/scanner_ai.py: Added module aliases matching project structure specifications.
- Updated src/commitguard/core/git.py: Added `get_raw_staged_diff()` for raw diff capture.
- Updated src/commitguard/cli.py: Integrated Pass 2 AI reviewer into `commitguard check` with findings table rendering, severity threshold blocking, and offline/missing-key handling.
- Updated README.md: Comprehensive developer documentation with centered badges, ASCII preview, quickstart guide, .commitguard.yaml reference, and Mermaid.js architecture flow.
- Created tests/test_sanitizer.py, tests/test_ai_reviewer.py: Added unit tests for diff sanitizer and multi-provider AI reviewer.
- Updated src/commitguard/core/entropy.py: Allowed quoted keys in `SECRET_CONTEXT_REGEX`, added comma/semicolon delimiters and optional Bearer prefix in `UNQUOTED_ASSIGN_REGEX`, excluded hash-suffixed keys from hex secret context, and suppressed `s3://`, `gs://`, `arn:aws:`, and SRI hashes via `is_benign_literal()`/`is_suppressed_token()`.
- Updated src/commitguard/core/scanner.py: Separated quoted vs. unquoted branches in `GENERIC_CREDENTIAL_REGEX` (supporting `:`, camelCase keys, `#`/spaces in quotes, rejecting `==`), added benign literal and code-identifier filtering, parenthesized `_is_unquoted_code_expression`, expanded Stripe/OpenAI/GitHub vendor patterns, and added substring pre-filters preserving <50ms latency.
- Updated src/commitguard/core/git.py: Replaced sequential `.replace()` calls in `_unquote_git_path()` with single-pass regex C-escape decoding.
- Updated tests/test_secret_scanner.py, tests/test_diff_parser.py: Added comprehensive Iteration 2 edge-case tests for JSON/colon/camelCase/Bearer secrets, false-positive suppression, and single-pass git path unescaping.
- Updated src/commitguard/core/git.py: Scoped diff metadata checks outside hunks (`not in_hunk`), switched `parse_unified_diff`/`get_staged_diff` to LF-only splitting and raw byte capture to prevent non-LF separator bypasses, fixed `BINARY_DIFF_REGEX` for `" and "`/quoted binary paths, and decoded C-escapes/octal UTF-8 in `_extract_paths_from_diff_header` and `_unquote_git_path`.
- Updated src/commitguard/core/entropy.py: Guarded `extract_entropy_candidates` regex scans by character presence, anchored `SECRET_CONTEXT_REGEX` to prevent multi-assignment context bleed, and exempted `http(s)://user:pass@` URLs from benign literal suppression.
- Updated src/commitguard/core/scanner.py: Added fast inline vendor/generic substring pre-filtering (~10-18ms for 1,000 lines) and optional key quotes in `AWS_SECRET_KEY_REGEX`.
- Updated tests/test_diff_parser.py, tests/test_secret_scanner.py: Added Iteration 3 hardening unit tests for hunk metadata injection, binary `" and "` paths, C-escaped headers, multi-assignment context isolation, basic-auth URL detection, and JSON-quoted AWS secret keys.
