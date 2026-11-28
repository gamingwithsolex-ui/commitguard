"""Data models and enums for CommitGuard."""

from enum import Enum
from typing import List, Tuple, Optional, Any
from pydantic import BaseModel, Field


def _other_severity_level(other: Any) -> Optional[int]:
    if isinstance(other, Severity):
        return other.level
    if isinstance(other, str):
        other_str = other.strip().upper()
        try:
            target_sev = Severity(other_str)
        except ValueError as e:
            raise TypeError(
                f"Comparison not supported between Severity and invalid string '{other}'"
            ) from e
        return target_sev.level
    return None


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    WARNING = "WARNING"
    INFO = "INFO"

    @property
    def level(self) -> int:
        _levels = {
            Severity.INFO: 1,
            Severity.WARNING: 2,
            Severity.CRITICAL: 3,
        }
        return _levels[self]

    def __ge__(self, other: Any) -> bool:
        other_level = _other_severity_level(other)
        if other_level is None:
            return NotImplemented
        return self.level >= other_level

    def __gt__(self, other: Any) -> bool:
        other_level = _other_severity_level(other)
        if other_level is None:
            return NotImplemented
        return self.level > other_level

    def __le__(self, other: Any) -> bool:
        other_level = _other_severity_level(other)
        if other_level is None:
            return NotImplemented
        return self.level <= other_level

    def __lt__(self, other: Any) -> bool:
        other_level = _other_severity_level(other)
        if other_level is None:
            return NotImplemented
        return self.level < other_level


class FindingCategory(str, Enum):
    SECURITY = "SECURITY"
    BUG = "BUG"
    STYLE = "STYLE"
    RULE_VIOLATION = "RULE_VIOLATION"


class ReviewFinding(BaseModel):
    file: str
    line: int
    severity: Severity
    category: FindingCategory
    message: str
    suggested_fix: str = ""


class ReviewResult(BaseModel):
    summary: str
    findings: List[ReviewFinding] = Field(default_factory=list)


class SecretFinding(BaseModel):
    file: str
    line: int
    secret_type: str
    masked_value: str
    raw_match: str


class DiffChunk(BaseModel):
    file_path: str
    added_lines: List[Tuple[int, str]] = Field(default_factory=list)
    is_binary: bool = False
    is_deleted: bool = False
