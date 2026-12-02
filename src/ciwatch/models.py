"""Core data models for ciwatch."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity levels aligned with SARIF."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def sarif_level(self) -> str:
        """Map severity to SARIF level."""
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(slots=True)
class Finding:
    """A CI/CD security or git-tampering finding."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    evidence: str = ""
    location: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data
