"""Tests for CommitGuard configuration schema, loader, and models."""

from pathlib import Path
import pytest
import yaml
from pydantic import ValidationError

from commitguard.models import (
    Severity,
    FindingCategory,
    ReviewFinding,
    ReviewResult,
    SecretFinding,
    DiffChunk,
)
from commitguard.config import (
    AIProvider,
    ReviewConfig,
    AIConfig,
    SecretsConfig,
    CommitGuardConfig,
    generate_default_yaml,
)


def test_default_config_instantiation():
    """Test that CommitGuardConfig instantiates with complete sensible defaults."""
    cfg = CommitGuardConfig()

    assert cfg.review.severity_threshold == Severity.CRITICAL
    assert cfg.review.max_diff_lines == 800
    assert len(cfg.review.rules) >= 4
    assert any("SQL" in r for r in cfg.review.rules)

    assert cfg.ai.provider == AIProvider.GEMINI
    assert cfg.ai.model is None
    assert cfg.ai.get_effective_model() == "gemini-2.5-flash"
    assert cfg.ai.temperature == 0.1
    assert cfg.ai.timeout == 30.0

    assert cfg.secrets.entropy_threshold == 4.5
    assert len(cfg.ignore) >= 10
    assert "tests/**" in cfg.ignore


def test_config_load_nonexistent_returns_defaults(tmp_path, monkeypatch):
    """When .commitguard.yaml is absent, load(None) returns zero-config defaults."""
    monkeypatch.chdir(tmp_path)
    cfg = CommitGuardConfig.load(None)
    assert cfg.review.severity_threshold == Severity.CRITICAL
    assert cfg.ai.provider == AIProvider.GEMINI


def test_config_load_missing_explicit_path_raises_file_not_found(tmp_path):
    """When explicit path does not exist, FileNotFoundError is raised."""
    missing = tmp_path / "missing.yaml"
    with pytest.raises(FileNotFoundError, match="Configuration file not found"):
        CommitGuardConfig.load(missing)


def test_config_load_empty_file_returns_defaults(tmp_path):
    """An empty configuration file returns default configuration."""
    empty_file = tmp_path / ".commitguard.yaml"
    empty_file.write_text("", encoding="utf-8")
    cfg = CommitGuardConfig.load(empty_file)
    assert cfg.review.severity_threshold == Severity.CRITICAL
    assert cfg.secrets.entropy_threshold == 4.5


def test_config_load_invalid_yaml_raises_value_error(tmp_path):
    """Invalid YAML syntax raises a ValueError."""
    bad_yaml = tmp_path / ".commitguard.yaml"
    bad_yaml.write_text("review:\n  severity_threshold: [invalid yaml: {", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid YAML"):
        CommitGuardConfig.load(bad_yaml)


def test_config_load_non_dict_yaml_raises_value_error(tmp_path):
    """YAML file containing a scalar or list raises a ValueError."""
    list_yaml = tmp_path / ".commitguard.yaml"
    list_yaml.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must contain a YAML mapping/dictionary"):
        CommitGuardConfig.load(list_yaml)


def test_config_partial_override(tmp_path):
    """Partial YAML configuration cleanly overrides specified fields while keeping defaults."""
    config_file = tmp_path / ".commitguard.yaml"
    config_file.write_text(
        """
review:
  severity_threshold: WARNING
ai:
  provider: openai
  model: gpt-4o
""",
        encoding="utf-8",
    )
    cfg = CommitGuardConfig.load(config_file)
    assert cfg.review.severity_threshold == Severity.WARNING
    assert cfg.review.max_diff_lines == 800  # Default preserved
    assert cfg.ai.provider == AIProvider.OPENAI
    assert cfg.ai.model == "gpt-4o"
    assert cfg.ai.get_effective_model() == "gpt-4o"
    assert cfg.secrets.entropy_threshold == 4.5  # Default preserved


def test_severity_case_insensitive_normalization():
    """Severity thresholds are case-insensitively normalized."""
    for val, expected in [
        ("critical", Severity.CRITICAL),
        ("CRITICAL", Severity.CRITICAL),
        ("warning", Severity.WARNING),
        ("WARNING", Severity.WARNING),
        ("info", Severity.INFO),
        ("INFO", Severity.INFO),
    ]:
        rev = ReviewConfig(severity_threshold=val)
        assert rev.severity_threshold == expected


def test_provider_case_insensitive_normalization():
    """AI providers are case-insensitively normalized."""
    for val, expected in [
        ("gemini", AIProvider.GEMINI),
        ("GEMINI", AIProvider.GEMINI),
        ("openai", AIProvider.OPENAI),
        ("OpenAI", AIProvider.OPENAI),
        ("ollama", AIProvider.OLLAMA),
        ("OLLAMA", AIProvider.OLLAMA),
    ]:
        ai = AIConfig(provider=val)
        assert ai.provider == expected


def test_effective_model_fallbacks():
    """get_effective_model returns appropriate model for each provider when model is unset."""
    assert AIConfig(provider=AIProvider.GEMINI).get_effective_model() == "gemini-2.5-flash"
    assert AIConfig(provider=AIProvider.OPENAI).get_effective_model() == "gpt-4o-mini"
    assert AIConfig(provider=AIProvider.OLLAMA).get_effective_model() == "llama3.2"
    assert AIConfig(provider=AIProvider.OPENAI, model="custom-model").get_effective_model() == "custom-model"


def test_invalid_severity_raises_validation_error():
    """Unsupported severity thresholds raise ValidationError."""
    with pytest.raises(ValidationError):
        ReviewConfig(severity_threshold="FATAL")


def test_invalid_provider_raises_validation_error():
    """Unsupported AI providers raise ValidationError."""
    with pytest.raises(ValidationError):
        AIConfig(provider="anthropic")


def test_generate_default_yaml_is_valid_and_matches_defaults():
    """Starter YAML generated by generate_default_yaml parses into a valid CommitGuardConfig."""
    raw_yaml = generate_default_yaml()
    assert isinstance(raw_yaml, str)
    parsed = yaml.safe_load(raw_yaml)
    assert isinstance(parsed, dict)

    cfg = CommitGuardConfig.model_validate(parsed)
    assert cfg.review.severity_threshold == Severity.CRITICAL
    assert cfg.ai.provider == AIProvider.GEMINI
    assert cfg.secrets.entropy_threshold == 4.5


def test_severity_comparison_operators():
    """Severity levels correctly support mathematical ordering."""
    assert Severity.CRITICAL > Severity.WARNING
    assert Severity.WARNING > Severity.INFO
    assert Severity.CRITICAL > Severity.INFO

    assert Severity.CRITICAL >= Severity.CRITICAL
    assert Severity.CRITICAL >= Severity.WARNING
    assert Severity.WARNING >= Severity.INFO

    assert Severity.INFO < Severity.WARNING
    assert Severity.WARNING <= Severity.CRITICAL

    # String comparison support
    assert Severity.CRITICAL >= "CRITICAL"
    assert Severity.CRITICAL >= "warning"
    assert Severity.INFO < "warning"

    # Levels
    assert Severity.INFO.level == 1
    assert Severity.WARNING.level == 2
    assert Severity.CRITICAL.level == 3


def test_data_models_instantiation():
    """Verify ReviewFinding, ReviewResult, SecretFinding, and DiffChunk instantiate correctly."""
    finding = ReviewFinding(
        file="src/auth.py",
        line=42,
        severity=Severity.CRITICAL,
        category=FindingCategory.SECURITY,
        message="SQL Injection detected",
        suggested_fix="Use parameterized queries",
    )
    assert finding.file == "src/auth.py"
    assert finding.severity == Severity.CRITICAL
    assert finding.category == FindingCategory.SECURITY

    result = ReviewResult(summary="Review completed", findings=[finding])
    assert result.summary == "Review completed"
    assert len(result.findings) == 1
    assert result.findings[0].line == 42

    secret = SecretFinding(
        file=".env",
        line=1,
        secret_type="AWS Access Key",
        masked_value="AKIA...MPLE",
        raw_match="AKIAIOSFODNN7EXAMPLE",
    )
    assert secret.secret_type == "AWS Access Key"
    assert secret.masked_value == "AKIA...MPLE"

    chunk = DiffChunk(
        file_path="main.py",
        added_lines=[(1, "import os"), (2, "print('hello')")],
        is_binary=False,
        is_deleted=False,
    )
    assert chunk.file_path == "main.py"
    assert len(chunk.added_lines) == 2
    assert chunk.added_lines[0] == (1, "import os")


def test_severity_string_comparison_whitespace_and_invalid():
    """Severity comparison strips/uppercases valid strings and raises TypeError on invalid strings."""
    assert (Severity.INFO > " critical ") is False
    assert (Severity.INFO >= " critical ") is False
    assert (Severity.INFO < " critical ") is True
    assert (Severity.WARNING >= "  warning  ") is True

    with pytest.raises(TypeError, match="Comparison not supported"):
        _ = Severity.CRITICAL <= "FATAL"

    with pytest.raises(TypeError, match="Comparison not supported"):
        _ = Severity.INFO > "invalid"

    with pytest.raises(TypeError):
        _ = Severity.CRITICAL >= 123


@pytest.mark.parametrize("raw_yaml", ["[]\n", "false\n", "0\n", '""\n'])
def test_config_load_falsy_non_mapping_yaml_raises_value_error(tmp_path, raw_yaml):
    """Falsy non-mapping YAML values ([], false, 0, '') must raise ValueError, not return defaults."""
    cfg_file = tmp_path / ".commitguard.yaml"
    cfg_file.write_text(raw_yaml, encoding="utf-8")
    with pytest.raises(ValueError, match="must contain a YAML mapping/dictionary"):
        CommitGuardConfig.load(cfg_file)


@pytest.mark.parametrize("raw_yaml", ["{}\n", "null\n", "# only comment\n"])
def test_config_load_empty_mapping_or_null_returns_defaults(tmp_path, raw_yaml):
    """Empty YAML mapping {}, null, or comment-only files return default CommitGuardConfig."""
    cfg_file = tmp_path / ".commitguard.yaml"
    cfg_file.write_text(raw_yaml, encoding="utf-8")
    cfg = CommitGuardConfig.load(cfg_file)
    assert cfg == CommitGuardConfig()


def test_config_numeric_validation_bounds():
    """Invalid boundary values and booleans for numeric config fields raise ValidationError."""
    with pytest.raises(ValidationError):
        ReviewConfig(max_diff_lines=-1)
    with pytest.raises(ValidationError):
        ReviewConfig(max_diff_lines=-10)
    with pytest.raises(ValidationError):
        ReviewConfig(max_diff_lines=True)
    with pytest.raises(ValidationError):
        ReviewConfig(max_diff_lines=False)

    with pytest.raises(ValidationError):
        AIConfig(timeout=0.0)
    with pytest.raises(ValidationError):
        AIConfig(timeout=-5.0)

    with pytest.raises(ValidationError):
        AIConfig(temperature=-0.1)
    with pytest.raises(ValidationError):
        AIConfig(temperature=2.1)

    with pytest.raises(ValidationError):
        SecretsConfig(entropy_threshold=-0.1)

    # Valid boundary values
    assert ReviewConfig(max_diff_lines=0).max_diff_lines == 0
    assert ReviewConfig(max_diff_lines=1).max_diff_lines == 1
    assert AIConfig(temperature=0.0).temperature == 0.0
    assert AIConfig(temperature=2.0).temperature == 2.0
    assert SecretsConfig(entropy_threshold=0.0).entropy_threshold == 0.0
