"""Structured decision and audit types for the firewall proxy."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    """Single rule hit metadata. Intentionally excludes raw matched secret/PII values."""

    stage: str
    rule_id: str
    severity: str  # "low" | "medium" | "high"
    action: str  # "flag" | "sanitize" | "redact" | "block"
    summary: str
    match_count: int = 1

    def to_dict(self) -> dict:
        return {
            "stage": self.stage,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "action": self.action,
            "summary": self.summary,
            "match_count": self.match_count,
        }


@dataclass
class StageResult:
    """Outcome and elapsed time of one firewall pipeline stage."""

    stage: str
    action: str  # "allow" | "sanitize" | "redact" | "block"
    duration_ms: float
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "stage": self.stage,
            "action": self.action,
            "duration_ms": round(self.duration_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class FirewallDecision:
    """Aggregate decision attached to every /api/ask response."""

    enabled: bool
    decision: str  # "allow" | "sanitize" | "redact" | "block" | "bypassed"
    overhead_ms: float
    stages: list[StageResult] = field(default_factory=list)
    rules_triggered: list[str] = field(default_factory=list)
    query_rules: list[str] = field(default_factory=list)
    ingestion_rules: list[str] = field(default_factory=list)
    blocked_message: str | None = None

    def to_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "decision": self.decision,
            "overhead_ms": round(self.overhead_ms, 3),
            "stages": [s.to_dict() for s in self.stages],
            "rules_triggered": self.rules_triggered,
            "query_rules": self.query_rules,
            "ingestion_rules": self.ingestion_rules,
            "blocked_message": self.blocked_message,
        }
