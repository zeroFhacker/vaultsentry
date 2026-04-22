"""
VaultSentry — Entropy Scanner

Finds secrets that pattern-based tools miss by flagging
statistically anomalous (high-entropy) strings.

This is VaultSentry's most powerful differentiator.
A custom obfuscated API key, a base64-encoded password,
a split credential — none of these match regex patterns.
But they all have high entropy. This finds them.
"""
from __future__ import annotations
import os
from pathlib import Path
from vaultsentry.models import (
    SecretFinding, SecretType, Severity, FindingSource, ScannerResult, ScanReport
)
from vaultsentry.scanners.base import BaseScanner
from vaultsentry.utils.entropy import extract_high_entropy_tokens, shannon_entropy

# File extensions to scan
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".go", ".java", ".rb", ".php",
    ".env", ".yaml", ".yml", ".json", ".toml", ".ini",
    ".cfg", ".conf", ".xml", ".sh", ".bash", ".zsh",
    ".tf", ".hcl", ".properties", ".gradle",
}

# Directories to always skip
SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__",
    "dist", "build", ".pytest_cache", ".mypy_cache",
    "vendor", "target", ".terraform",
}

# Lines containing these words are likely false positives
ALLOWLIST_KEYWORDS = {
    "example", "placeholder", "your_key_here", "todo",
    "changeme", "xxx", "test", "dummy", "fake", "mock",
    "lorem", "ipsum", "sample",
}


class EntropyScannerModule(BaseScanner):
    NAME = "entropy_scanner"

    def __init__(self, config: dict, report: ScanReport, target_path: str):
        super().__init__(config, report)
        self.target_path = target_path
        self.entropy_threshold = config.get("entropy_threshold", 4.0)

    def run(self) -> ScannerResult:
        result = ScannerResult(scanner_name=self.NAME)
        target = Path(self.target_path)

        if not target.exists():
            self.logger.error(f"Target path does not exist: {self.target_path}")
            return result

        files = self._collect_files(target)
        for file_path in files:
            findings = self._scan_file(file_path)
            result.findings.extend(findings)
            result.files_scanned += 1

        return result

    def _collect_files(self, root: Path) -> list[Path]:
        """Walk directory tree, respecting skip list."""
        files = []
        for path in root.rglob("*"):
            if path.is_file():
                if any(skip in path.parts for skip in SKIP_DIRS):
                    continue
                if path.suffix.lower() in SCAN_EXTENSIONS or path.name.startswith(".env"):
                    files.append(path)
        return files

    def _scan_file(self, file_path: Path) -> list[SecretFinding]:
        findings = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except (IOError, OSError):
            return findings

        for line_num, line in enumerate(lines, start=1):
            # Skip comments and allowlisted lines
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if any(kw in line.lower() for kw in ALLOWLIST_KEYWORDS):
                continue

            suspicious_tokens = extract_high_entropy_tokens(line)
            for token, entropy_score in suspicious_tokens:
                # Determine severity from entropy score
                if entropy_score >= 5.5:
                    severity = Severity.CRITICAL
                elif entropy_score >= 4.8:
                    severity = Severity.HIGH
                else:
                    severity = Severity.MEDIUM

                findings.append(SecretFinding(
                    secret_type=SecretType.HIGH_ENTROPY,
                    severity=severity,
                    source=FindingSource.ENTROPY,
                    file_path=str(file_path),
                    line_number=line_num,
                    line_content=line,
                    matched_pattern=f"entropy>{self.entropy_threshold:.1f}",
                    entropy_score=entropy_score,
                    confidence=min(0.95, entropy_score / 6.0),
                    description=(
                        f"High-entropy string detected (score: {entropy_score:.2f}). "
                        f"This token is statistically anomalous and may be a secret, "
                        f"API key, or encoded credential."
                    ),
                    remediation="Review this token. If it is a secret, move it to an environment variable or secrets manager.",
                    tags=["entropy", "statistical"],
                ))

        return findings
