"""
VaultSentry — Pattern Scanner

Matches 80+ regex patterns against every line of every file.
Each pattern is tuned for a specific secret format with
severity, confidence, and remediation guidance.
"""
from __future__ import annotations
from pathlib import Path
from vaultsentry.models import (
    SecretFinding, FindingSource, ScannerResult, ScanReport
)
from vaultsentry.scanners.base import BaseScanner
from vaultsentry.rules.patterns import get_all_patterns
from vaultsentry.utils.entropy import shannon_entropy
from vaultsentry.scanners.entropy_scanner import SCAN_EXTENSIONS, SKIP_DIRS, ALLOWLIST_KEYWORDS


class PatternScannerModule(BaseScanner):
    NAME = "pattern_scanner"

    def __init__(self, config: dict, report: ScanReport, target_path: str):
        super().__init__(config, report)
        self.target_path = target_path
        self.patterns = get_all_patterns()

    def run(self) -> ScannerResult:
        result = ScannerResult(scanner_name=self.NAME)
        target = Path(self.target_path)

        if not target.exists():
            return result

        for path in target.rglob("*"):
            if not path.is_file():
                continue
            if any(skip in path.parts for skip in SKIP_DIRS):
                continue
            if path.suffix.lower() not in SCAN_EXTENSIONS and not path.name.startswith(".env"):
                continue

            findings = self._scan_file(path)
            result.findings.extend(findings)
            result.files_scanned += 1

        return result

    def _scan_file(self, file_path: Path) -> list[SecretFinding]:
        findings = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except (IOError, OSError):
            return findings

        for line_num, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if any(kw in line.lower() for kw in ALLOWLIST_KEYWORDS):
                continue

            for pattern in self.patterns:
                match = pattern.pattern.search(line)
                if match:
                    matched_text = match.group(0)
                    entropy = shannon_entropy(matched_text)

                    findings.append(SecretFinding(
                        secret_type=pattern.secret_type,
                        severity=pattern.severity,
                        source=FindingSource.PATTERN,
                        file_path=str(file_path),
                        line_number=line_num,
                        line_content=line,
                        matched_pattern=pattern.name,
                        entropy_score=entropy,
                        confidence=pattern.confidence,
                        description=pattern.description,
                        remediation=pattern.remediation,
                        tags=pattern.tags or [],
                    ))
                    break  # One finding per line per pattern pass

        return findings
