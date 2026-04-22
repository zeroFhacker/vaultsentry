"""VaultSentry — Core Data Models"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional
import json


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SecretType(str, Enum):
    AWS_KEY = "aws_key"
    GITHUB_TOKEN = "github_token"
    STRIPE_KEY = "stripe_key"
    OPENAI_KEY = "openai_key"
    PRIVATE_KEY = "private_key"
    JWT_TOKEN = "jwt_token"
    DATABASE_URL = "database_url"
    GENERIC_API_KEY = "generic_api_key"
    HIGH_ENTROPY = "high_entropy"
    HARDCODED_PASSWORD = "hardcoded_password"
    GIT_HISTORY = "git_history"
    UNKNOWN = "unknown"


class FindingSource(str, Enum):
    ENTROPY = "entropy_scanner"
    PATTERN = "pattern_scanner"
    GIT = "git_archaeologist"
    DOCKER = "docker_inspector"
    CONFIG = "config_auditor"


@dataclass
class SecretFinding:
    secret_type: SecretType
    severity: Severity
    source: FindingSource
    file_path: str
    line_number: int
    line_content: str
    matched_pattern: str
    entropy_score: float
    confidence: float
    description: str
    remediation: str
    commit_hash: str = ""
    commit_date: str = ""
    tags: list[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    suppressed: bool = False

    def redacted_content(self) -> str:
        content = self.line_content.strip()
        if len(content) > 80:
            return content[:40] + "..." + content[-20:]
        return content

    def to_dict(self) -> dict:
        return {
            "secret_type": self.secret_type.value,
            "severity": self.severity.value,
            "source": self.source.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_preview": self.redacted_content(),
            "matched_pattern": self.matched_pattern,
            "entropy_score": round(self.entropy_score, 3),
            "confidence": round(self.confidence, 3),
            "description": self.description,
            "remediation": self.remediation,
            "commit_hash": self.commit_hash,
            "tags": self.tags,
        }


@dataclass
class ScannerResult:
    scanner_name: str
    findings: list[SecretFinding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def finding_count(self) -> int:
        return len([f for f in self.findings if not f.suppressed])

    def critical_count(self) -> int:
        return len([f for f in self.findings if f.severity == Severity.CRITICAL])

    def to_dict(self) -> dict:
        return {
            "scanner": self.scanner_name,
            "files_scanned": self.files_scanned,
            "findings": self.finding_count,
            "critical": self.critical_count(),
        }


@dataclass
class ScanReport:
    target_path: str
    scanner_results: list[ScannerResult] = field(default_factory=list)
    risk_score: int = 0
    risk_label: str = "CLEAN"
    total_findings: int = 0
    total_files_scanned: int = 0
    scan_start: datetime = field(default_factory=datetime.utcnow)
    scan_end: Optional[datetime] = None
    errors: list[dict] = field(default_factory=list)

    def all_findings(self) -> list[SecretFinding]:
        findings = []
        for sr in self.scanner_results:
            findings.extend([f for f in sr.findings if not f.suppressed])
        return findings

    def findings_by_severity(self, sev: Severity) -> list[SecretFinding]:
        return [f for f in self.all_findings() if f.severity == sev]

    def add_scanner_result(self, result: ScannerResult) -> None:
        self.scanner_results.append(result)
        self.total_findings += result.finding_count
        self.total_files_scanned += result.files_scanned

    def to_dict(self) -> dict:
        return {
            "meta": {
                "target": self.target_path,
                "scan_start": self.scan_start.isoformat(),
                "scan_end": self.scan_end.isoformat() if self.scan_end else None,
                "vaultsentry_version": "1.0.0",
            },
            "risk": {
                "score": self.risk_score,
                "label": self.risk_label,
                "total_findings": self.total_findings,
                "total_files_scanned": self.total_files_scanned,
            },
            "scanners": [sr.to_dict() for sr in self.scanner_results],
            "findings": [f.to_dict() for f in self.all_findings()],
            "errors": self.errors,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
