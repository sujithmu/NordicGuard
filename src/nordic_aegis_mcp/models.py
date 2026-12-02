"""Pydantic schemas for Nordic Aegis MCP findings and reports."""

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Finding(BaseModel):
    rule_id: str = Field(..., description="Unique rule identifier, e.g. GDPR-PNR-001 or MCP03-RUGPULL")
    title: str
    severity: Severity
    category: str = Field(..., description="GDPR / Schrems II / OWASP LLM / OWASP MCP")
    regulation_or_owasp: str = Field(..., description="Mapped GDPR Article, IMY guideline, or OWASP ID")
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    evidence: str = Field(..., description="Redacted or contextual snippet demonstrating the issue")
    remediation: str = Field(..., description="Actionable fix recommendation")


class AuditSummary(BaseModel):
    target: str
    total_findings: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    findings: list[Finding] = Field(default_factory=list)
