"""
VaultSentry — Git Archaeologist

Digs through the entire git history of a repository looking
for secrets that were committed and then deleted.

Why this matters:
  Developers often commit a secret, realize their mistake,
  and delete it in the next commit. The secret is gone from
  the current codebase — but it is PERMANENTLY in git history.
  Anyone who clones the repo can see it with git log -p.

This module checks every commit, every diff, for secrets.
"""
from __future__ import annotations
import subprocess
from pathlib import Path
from vaultsentry.models import (
    SecretFinding, SecretType, Severity, FindingSource, ScannerResult, ScanReport
)
from vaultsentry.scanners.base import BaseScanner
from vaultsentry.rules.patterns import get_all_patterns
from vaultsentry.utils.entropy import extract_high_entropy_tokens


class GitArchaeologistModule(BaseScanner):
    NAME = "git_archaeologist"

    def __init__(self, config: dict, report: ScanReport, target_path: str):
        super().__init__(config, report)
        self.target_path = target_path
        self.patterns = get_all_patterns()
        self.max_commits = config.get("max_git_commits", 500)

    def run(self) -> ScannerResult:
        result = ScannerResult(scanner_name=self.NAME)
        target = Path(self.target_path)

        if not self._is_git_repo(target):
            self.logger.info("Not a git repository — skipping git history scan")
            return result

        commits = self._get_commits(target)
        self.logger.info(f"Scanning {len(commits)} commits...")

        for commit_hash in commits:
            diff = self._get_commit_diff(target, commit_hash)
            if not diff:
                continue

            findings = self._scan_diff(diff, commit_hash)
            result.findings.extend(findings)
            result.files_scanned += 1

        return result

    def _is_git_repo(self, path: Path) -> bool:
        return (path / ".git").exists()

    def _get_commits(self, path: Path) -> list[str]:
        """Get list of commit hashes."""
        try:
            result = subprocess.run(
                ["git", "log", "--format=%H", f"-{self.max_commits}"],
                cwd=path,
                capture_output=True,
                text=True,
                timeout=30,
            )
            return [line.strip() for line in result.stdout.splitlines() if line.strip()]
        except (subprocess.TimeoutExpired, FileNotFoundError):
            self.logger.warning("git command failed — is git installed?")
            return []

    def _get_commit_diff(self, path: Path, commit_hash: str) -> str:
        """Get the diff introduced by a specific commit."""
        try:
            result = subprocess.run(
                ["git", "show", "--format=", commit_hash],
                cwd=path,
                capture_output=True,
                text=True,
                timeout=15,
                errors="ignore",
            )
            return result.stdout
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return ""

    def _scan_diff(self, diff: str, commit_hash: str) -> list[SecretFinding]:
        """Scan a git diff for secrets — only added lines (starting with +)."""
        findings = []
        current_file = "unknown"

        for line_num, line in enumerate(diff.splitlines(), start=1):
            # Track which file we're in
            if line.startswith("+++ b/"):
                current_file = line[6:].strip()
                continue

            # Only scan added lines
            if not line.startswith("+") or line.startswith("+++"):
                continue

            content = line[1:]  # Strip the leading +

            # Pattern matching
            for pattern in self.patterns:
                match = pattern.pattern.search(content)
                if match:
                    findings.append(SecretFinding(
                        secret_type=pattern.secret_type,
                        severity=pattern.severity,
                        source=FindingSource.GIT,
                        file_path=current_file,
                        line_number=line_num,
                        line_content=content,
                        matched_pattern=pattern.name,
                        entropy_score=0.0,
                        confidence=pattern.confidence * 0.9,
                        description=f"[GIT HISTORY] {pattern.description}",
                        remediation=f"This secret was committed in {commit_hash[:8]}. {pattern.remediation} Also purge git history using git-filter-repo.",
                        commit_hash=commit_hash,
                        tags=["git-history", "deleted-secret"] + (pattern.tags or []),
                    ))
                    break

            # Entropy analysis on git diff lines
            suspicious = extract_high_entropy_tokens(content)
            for token, entropy_score in suspicious:
                if entropy_score >= 5.0:
                    findings.append(SecretFinding(
                        secret_type=SecretType.HIGH_ENTROPY,
                        severity=Severity.HIGH,
                        source=FindingSource.GIT,
                        file_path=current_file,
                        line_number=line_num,
                        line_content=content,
                        matched_pattern=f"git_entropy>{entropy_score:.1f}",
                        entropy_score=entropy_score,
                        confidence=0.75,
                        description=f"[GIT HISTORY] High-entropy string in commit {commit_hash[:8]}",
                        remediation="Review this commit. If it contains a secret, purge git history and rotate the credential.",
                        commit_hash=commit_hash,
                        tags=["git-history", "entropy"],
                    ))

        return findings
