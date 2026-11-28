"""Unit and performance tests for CommitGuard Pass 1 secret scanner and entropy engine."""

import math
import time
import pytest

from commitguard.config import SecretsConfig
from commitguard.core.entropy import (
    calculate_entropy,
    calculate_shannon_entropy,
    extract_entropy_candidates,
    is_benign_literal,
    is_high_entropy,
)
from commitguard.core.scanner import _is_unquoted_code_expression, mask_secret, scan_secrets
from commitguard.models import DiffChunk


class TestRegexPatterns:
    """Tests for all 8 precompiled vendor and generic credential regex patterns."""

    @pytest.mark.parametrize(
        "line,expected_substring",
        [
            ('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"', "AWS Access Key"),
            ("temp_key = 'ASIAI44QH8DHBEXAMPLE'", "AWS Access Key"),
            (
                "aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'",
                "AWS Secret Access Key",
            ),
            (f'stripe.api_key = "{"sk_" + "live_"}51NzT12ExampleKeyXYZ9876543210123456"', "Stripe"),
            (f"STRIPE_RESTRICTED = '{\"rk_\" + \"live_\"}51NzT12ExampleRestrictedKey98765'", "Stripe"),
            (
                'OPENAI_API_KEY = "sk-proj-abc123xyz456_very_long_secret_key_value_here_7890"',
                "OpenAI",
            ),
            ("openai_key = 'sk-1234567890abcdefghijklmnopqrstuvwxyzAB'", "OpenAI"),
            (
                'OPENAI_ADMIN = "sk-admin-abc123xyz456_very_long_admin_key_value_here_7890"',
                "OpenAI",
            ),
            ("GEMINI_API_KEY='AIzaSyDummySecretKey1234567890abcdef123'", "Gemini"),
            ("GH_TOKEN = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'", "GitHub"),
            (
                "GH_PAT = 'github_pat_11AEXAMPLE0123456789abcdefghijklmnopqrstuvwxyz_ABCDEFGHIJKLMNOPQRSTUVWXYZ'",
                "GitHub",
            ),
            ("GH_OAUTH = 'gho_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'", "GitHub"),
            ("GH_APP = 'ghs_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'", "GitHub"),
            ("-----BEGIN RSA PRIVATE KEY-----", "Private Key"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "Private Key"),
            ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "Private Key"),
            ("DB_PASSWORD = 'super_secret_production_password_123!'", "Generic Credential"),
            ("DATABASE_URL=postgres://admin:secretpass123@db.internal:5432/prod", "Generic Credential"),
        ],
    )
    def test_detects_all_vendor_and_generic_secrets(self, line: str, expected_substring: str):
        chunk = DiffChunk(file_path="secrets.py", added_lines=[(12, line)])
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert expected_substring in findings[0].secret_type
        assert findings[0].file == "secrets.py"
        assert findings[0].line == 12
        assert findings[0].raw_match not in findings[0].masked_value

    @pytest.mark.parametrize(
        "line",
        [
            'AWS_KEY = "AKIA_SHORT"',
            'AWS_LOWER = "akia1234567890123456"',
            'STRIPE_TEST = "sk_test_51NzT12ExampleKeyXYZ987654321"',
            'OPENAI_SHORT = "sk-short"',
            'GEMINI_SHORT = "AIzaSy_short"',
            'GITHUB_SHORT = "ghp_short"',
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----",
            'API_KEY = os.environ["AWS_KEY"]',
            'AWS_SECRET_KEY = os.environ.get("AWS_SECRET_KEY")',
            'TOKEN = os.getenv("SERVICE_TOKEN")',
        ],
    )
    def test_ignores_safe_and_non_secret_patterns(self, line: str):
        chunk = DiffChunk(file_path="safe.py", added_lines=[(1, line)])
        findings = scan_secrets([chunk], SecretsConfig())
        assert findings == []


class TestShannonEntropyAndSuppressions:
    """Tests for Shannon entropy calculations and false-positive suppressions."""

    def test_shannon_entropy_math_accuracy(self):
        assert calculate_shannon_entropy("") == 0.0
        assert calculate_shannon_entropy("aaaaaaaaaa") == 0.0
        assert math.isclose(calculate_shannon_entropy("ab"), 1.0, rel_tol=1e-9)
        assert math.isclose(calculate_shannon_entropy("abcd"), 2.0, rel_tol=1e-9)
        assert calculate_entropy("abcd") == calculate_shannon_entropy("abcd")

    def test_uuids_suppressed(self):
        uuids = [
            "550e8400-e29b-41d4-a716-446655440000",
            "C73BCDCC-2669-4BF6-81D3-E4AE73FB11FD",
            "{c73bcdcc-2669-4bf6-81d3-e4ae73fb11fd}",
        ]
        for u in uuids:
            assert is_high_entropy(u) is False
            chunk = DiffChunk(file_path="ids.py", added_lines=[(1, f'REQ_ID = "{u}"')])
            assert scan_secrets([chunk], SecretsConfig()) == []

    def test_sha256_and_git_hashes_without_secret_context_suppressed(self):
        sha1_hash = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
        sha256_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert is_high_entropy(sha1_hash, has_assignment_context=False) is False
        assert is_high_entropy(sha256_hash, has_assignment_context=False) is False

        chunk = DiffChunk(
            file_path="checksums.py",
            added_lines=[
                (1, f'GIT_SHA = "{sha1_hash}"'),
                (2, f'FILE_SHA256 = "{sha256_hash}"'),
            ],
        )
        assert scan_secrets([chunk], SecretsConfig()) == []

    def test_hex_string_with_secret_assignment_context_detected(self):
        hex_secret = "a3f8c2e9d1b40756e8f2a9c4d7b10358f6e2a4c8d9b0123456789abcdef01234"
        assert is_high_entropy(hex_secret, has_assignment_context=True) is True

        chunk = DiffChunk(
            file_path="hmac_cfg.py",
            added_lines=[(3, f'signing_hmac_hex = "{hex_secret}"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "High-Entropy" in findings[0].secret_type

    @pytest.mark.parametrize(
        "placeholder",
        [
            "test_value_with_enough_length_123456",
            "example_token_string_9876543210",
            "dummy_secret_value_for_ci_pipeline",
            "mock_credential_abcdef1234567890",
            "placeholder_key_value_xyz123456",
            "fake_auth_token_abcdef_987654321",
            "changeme_before_deploy_12345678",
            "your_api_key_goes_here_12345678",
            "sample_token_for_docs_123456789",
        ],
    )
    def test_placeholder_words_suppressed(self, placeholder: str):
        assert is_high_entropy(placeholder) is False

    def test_unstructured_high_entropy_literal_detected(self):
        random_token = "7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a"
        assert is_high_entropy(random_token) is True
        chunk = DiffChunk(
            file_path="client.py",
            added_lines=[(9, f'CLIENT_VAL = "{random_token}"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "High-Entropy" in findings[0].secret_type
        assert findings[0].raw_match == random_token


class TestMaskingAndChunkFiltering:
    """Tests for secret masking and skipping deleted/binary DiffChunks."""

    def test_mask_secret_formats(self):
        assert mask_secret("AKIAIOSFODNN7EXAMPLE") == "AKIA...MPLE"
        assert mask_secret("sk_" + "live_51Abcdefghijklmnopqrstuvw") == ("sk_" + "live_...tuvw")
        assert mask_secret("-----BEGIN RSA PRIVATE KEY-----") == "-----BEGIN ... PRIVATE KEY-----"
        assert mask_secret("abcdefgh") == "ab...gh"
        assert mask_secret("abcd") == "***"

    def test_deleted_and_binary_chunks_skipped(self):
        chunks = [
            DiffChunk(
                file_path="deleted.py",
                added_lines=[(1, 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')],
                is_deleted=True,
            ),
            DiffChunk(
                file_path="image.png",
                added_lines=[(1, 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')],
                is_binary=True,
            ),
        ]
        assert scan_secrets(chunks, SecretsConfig()) == []


def test_performance_benchmark_1000_lines_under_50ms():
    """Pass 1 scanner evaluates 1,000 staged diff lines in under 50ms."""
    added = []
    for i in range(1, 1001):
        if i == 500:
            added.append((i, 'API_KEY = "sk-proj-abc123xyz456_very_long_secret_key_value_here_7890"'))
        elif i == 750:
            added.append((i, 'CLIENT_VAL = "7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a"'))
        else:
            added.append((i, f'def func_{i}(x, y): return x + y * {i} # normal code line'))

    chunk = DiffChunk(file_path="big_module.py", added_lines=added)

    start = time.perf_counter()
    findings = scan_secrets([chunk], SecretsConfig())
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert len(findings) == 2
    assert elapsed_ms < 50.0, f"Pass 1 took {elapsed_ms:.2f}ms (budget: <50ms)"


class TestIteration2EdgeCases:
    """Adversarial edge cases for JSON/colon/camelCase/Bearer secrets and FP suppression."""

    @pytest.mark.parametrize(
        "file_path,line,expected_substring",
        [
            (
                "secrets.json",
                '{"secret": "a3f8c2e9d1b40756e8f2a9c4d7b10358f6e2a4c8d9b0123456789abcdef01234"}',
                "Generic Credential",
            ),
            (
                "secrets.json",
                '{"api_key": "a3f8c2e9d1b40756e8f2a9c4d7b10358f6e2a4c8d9b0123456789abcdef01234"}',
                "Generic Credential",
            ),
            (
                "hmac.json",
                '{"signing_hmac": "a3f8c2e9d1b40756e8f2a9c4d7b10358f6e2a4c8d9b0123456789abcdef01234"}',
                "High-Entropy",
            ),
            ("config.yaml", "API_TOKEN : my_secret_val_123", "Generic Credential"),
            ("config.yaml", 'api_token: "my_secret_val_123"', "Generic Credential"),
            ("config.yaml", 'password: "hunter2password"', "Generic Credential"),
            ("config.json", '{"api_key": "short_secret_123"}', "Generic Credential"),
            ("config.yaml", 'apiKey: "my_short_secret_12"', "Generic Credential"),
            ("app.js", 'const apiKey = "my_secret_12345";', "Generic Credential"),
            ("app.ts", 'const secretKey = "my_secret_key_99";', "Generic Credential"),
            ("app.ts", 'const authToken = "my_auth_tok_99";', "Generic Credential"),
            ("app.ts", 'const accessKey = "my_access_key_99";', "Generic Credential"),
            ("db.py", 'DB_PASSWORD = "my#secret#password"', "Generic Credential"),
            ("db.py", 'DB_PASSWORD = "correct horse battery staple"', "Generic Credential"),
            (
                "auth.py",
                'TOKEN = "Bearer 7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a"',
                "Generic Credential",
            ),
            (
                "auth.py",
                'headers = {"Authorization": "Bearer 7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a"}',
                "Generic Credential",
            ),
            (
                "req.http",
                "Authorization: Bearer 7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a",
                "Generic Credential",
            ),
            ("dict.py", "api_key: 7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a,", "Generic Credential"),
            (
                "dict.py",
                "api_key: a3f8c2e9d1b40756e8f2a9c4d7b10358f6e2a4c8d9b0123456789abcdef01234,",
                "Generic Credential",
            ),
            ("app.js", "api_token: 7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a;", "Generic Credential"),
            ("stripe.py", f'STRIPE_105 = "{"sk_" + "live_"}{"A" * 105}"', "Stripe Live Key"),
            (
                "openai.py",
                'OPENAI_SVCACCT = "sk-svcacct-abc123xyz456_very_long_secret_key_value_here_7890"',
                "OpenAI API Key",
            ),
            (
                "github.py",
                'GITHUB_GHR = "ghr_a1B2c3D4e5a1B2c3D4e5a1B2c3D4e5a1B2c3"',
                "GitHub Token",
            ),
            (
                "vault.py",
                'SECRET_TOKEN = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
                "Generic Credential",
            ),
        ],
    )
    def test_iteration2_detects_all_edge_case_secrets(
        self, file_path: str, line: str, expected_substring: str
    ):
        chunk = DiffChunk(file_path=file_path, added_lines=[(1, line)])
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert expected_substring in findings[0].secret_type
        assert findings[0].raw_match not in findings[0].masked_value

    @pytest.mark.parametrize(
        "line",
        [
            'DB_PASSWORD = "changeme123"',
            'API_KEY = "your_api_key_here"',
            'SECRET_KEY = "placeholder_secret_value"',
            'TOKEN = "test_token_123456"',
            'API_KEY = "550e8400-e29b-41d4-a716-446655440000"',
            'SECRET_TOKEN = "{550e8400-e29b-41d4-a716-446655440000}"',
            'SECRET_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"',
            "if user_password==expected_pwd:",
            'if user_password == "super_secret_cmp_123":',
            "password = default_password",
            "password = hashed_password",
            "api_key = config_api_key_value",
            "api_key = client_api_key",
            "secret = user_secret_input",
            "password = hashedPassword",
            "api_key = user.api_key",
            'S3_URI = "s3://my-production-analytics-bucket/2026/11/25/data.parquet"',
            'GS_URI = "gs://my-gcs-bucket/2026/11/25/production-analytics.parquet"',
            'ARN = "arn:aws:iam::123456789012:role/ProductionServiceAccountRole"',
            'SRI = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="',
        ],
    )
    def test_iteration2_suppresses_placeholders_comparisons_variables_and_uris(self, line: str):
        chunk = DiffChunk(file_path="safe.py", added_lines=[(1, line)])
        assert scan_secrets([chunk], SecretsConfig()) == []

    def test_entropy_candidates_json_context_and_comma_delimiter(self):
        json_line = '{"secret": "a3f8c2e9d1b40756e8f2a9c4d7b10358f6e2a4c8d9b0123456789abcdef01234"}'
        cands = extract_entropy_candidates(json_line)
        assert len(cands) == 1
        assert cands[0][1] is True

        comma_line = "api_key: 7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a,"
        cands_comma = extract_entropy_candidates(comma_line)
        assert len(cands_comma) == 1
        assert cands_comma[0][0] == "7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a"
        assert cands_comma[0][1] is True

    def test_unquoted_code_expression_parenthesized_quote_check(self):
        # Defensive parenthesization: an unquoted call not ending in a quote must not
        # be treated as quoted even if its inner argument contains single quotes.
        assert _is_unquoted_code_expression("KEY = fn('secret_arg')", "fn('secret_arg')") is True


class TestIteration3Hardening:
    """Tests for multi-assignment context isolation, URL credentials, and JSON AWS secret keys."""

    def test_multi_assignment_does_not_bleed_secret_context(self):
        hex_sha = "a3f8c2e9d1b40756e8f2a9c4d7b10358f6e2a4c8d9b0123456789abcdef01234"
        safe_lines = [
            f'api_key = "short", commit_hash = "{hex_sha}"',
            f'secret_id = "123", public_key_sha256 = "{hex_sha}"',
            f'api_key = "short", note = "{hex_sha}"',
        ]
        for line in safe_lines:
            chunk = DiffChunk(file_path="multi.py", added_lines=[(1, line)])
            assert scan_secrets([chunk], SecretsConfig()) == []

        # Conversely, a hash assignment before a real token assignment preserves token context
        real_line = f'secret_hash = "123", token = "{hex_sha}"'
        cands = extract_entropy_candidates(real_line)
        assert len(cands) == 1
        assert cands[0][1] is True
        findings = scan_secrets(
            [DiffChunk(file_path="multi.py", added_lines=[(1, real_line)])],
            SecretsConfig(),
        )
        assert len(findings) == 1

    def test_http_url_with_embedded_credentials_not_suppressed(self):
        cred_url = "https://admin:7xK9pL2mQ5vY1wX8bF4dG0jR6tV3wZ9a@prod.internal/api"
        http_cred_url = "http://svc:super_secret_token_123@internal.local/v1"
        safe_url = "https://api.example.com/v1/users/foo:bar@baz"

        assert is_benign_literal(cred_url) is False
        assert is_benign_literal(http_cred_url) is False
        assert is_benign_literal(safe_url) is True

        for line in (
            f'URL = "{cred_url}"',
            'DATABASE_URL = "https://admin:secretpass123@prod.internal/api"',
        ):
            findings = scan_secrets(
                [DiffChunk(file_path="cfg.py", added_lines=[(1, line)])],
                SecretsConfig(),
            )
            assert len(findings) == 1

    def test_aws_secret_access_key_json_quoted_key_name(self):
        line = '{"aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}'
        findings = scan_secrets(
            [DiffChunk(file_path="aws.json", added_lines=[(1, line)])],
            SecretsConfig(),
        )
        assert len(findings) == 1
        assert findings[0].secret_type == "AWS Secret Access Key"
