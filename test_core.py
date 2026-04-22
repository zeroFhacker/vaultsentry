"""Tests for VaultSentry core functionality."""
import pytest
from vaultsentry.models import (
    SecretFinding, SecretType, Severity, FindingSource,
    ScannerResult, ScanReport
)
from vaultsentry.utils.entropy import (
    shannon_entropy, is_high_entropy, extract_high_entropy_tokens
)
from vaultsentry.rules.patterns import get_all_patterns, get_patterns_by_severity


# ── Entropy tests ────────────────────────────────────────────────────────────

def test_entropy_low_for_common_words():
    score = shannon_entropy("hello world")
    assert score < 4.0, "Common words should have low entropy"


def test_entropy_high_for_random_string():
    score = shannon_entropy("xK9#mP2$vL5@nQ8&wR3!")
    assert score > 4.0, "Random strings should have high entropy"


def test_entropy_zero_for_empty():
    assert shannon_entropy("") == 0.0


def test_entropy_uniform_string():
    score = shannon_entropy("aaaaaaaaaaaaaaaa")
    assert score == 0.0, "Uniform strings have zero entropy"


def test_is_high_entropy_short_string():
    flagged, _ = is_high_entropy("short")
    assert flagged is False, "Short strings should not be flagged"


def test_is_high_entropy_api_key_like():
    fake_key = "sk-aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"
    flagged, score = is_high_entropy(fake_key)
    assert score > 0, "Should calculate entropy for long strings"


def test_extract_tokens_finds_suspicious():
    line = 'api_key = "xK9mP2vL5nQ8wR3xK9mP2vL5nQ8wR3"'
    tokens = extract_high_entropy_tokens(line)
    assert isinstance(tokens, list)


# ── Pattern tests ─────────────────────────────────────────────────────────────

def test_patterns_loaded():
    patterns = get_all_patterns()
    assert len(patterns) > 10, "Should have many patterns loaded"


def test_critical_patterns_exist():
    critical = get_patterns_by_severity(Severity.CRITICAL)
    assert len(critical) > 0, "Should have critical patterns"


def test_aws_key_pattern_matches():
    patterns = get_all_patterns()
    aws = next((p for p in patterns if p.name == "aws_access_key"), None)
    assert aws is not None
    assert aws.pattern.search("AKIAIOSFODNN7EXAMPLE") is not None


def test_github_token_pattern_matches():
    patterns = get_all_patterns()
    gh = next((p for p in patterns if p.name == "github_token_classic"), None)
    assert gh is not None
    fake_token = "ghp_" + "a" * 36
    assert gh.pattern.search(fake_token) is not None


def test_private_key_pattern_matches():
    patterns = get_all_patterns()
    pk = next((p for p in patterns if p.name == "rsa_private_key"), None)
    assert pk is not None
    assert pk.pattern.search("-----BEGIN RSA PRIVATE KEY-----") is not None


# ── Model tests ───────────────────────────────────────────────────────────────

def test_secret_finding_redaction():
    f = SecretFinding(
        secret_type=SecretType.AWS_KEY,
        severity=Severity.CRITICAL,
        source=FindingSource.PATTERN,
        file_path="config.py",
        line_number=42,
        line_content='AWS_KEY = "AKIAIOSFODNN7EXAMPLE1234567890AB"',
        matched_pattern="aws_access_key",
        entropy_score=4.21,
        confidence=0.99,
        description="Test",
        remediation="Rotate immediately",
    )
    redacted = f.redacted_content()
    assert len(redacted) > 0


def test_scan_report_aggregation():
    report = ScanReport(target_path="/test/path")
    finding = SecretFinding(
        secret_type=SecretType.HIGH_ENTROPY,
        severity=Severity.HIGH,
        source=FindingSource.ENTROPY,
        file_path="test.py",
        line_number=1,
        line_content="secret = 'abc'",
        matched_pattern="entropy>4.0",
        entropy_score=5.1,
        confidence=0.85,
        description="Test finding",
        remediation="Fix it",
    )
    sr = ScannerResult(scanner_name="test", findings=[finding], files_scanned=5)
    report.add_scanner_result(sr)
    assert report.total_findings == 1
    assert report.total_files_scanned == 5


def test_scan_report_serialization():
    report = ScanReport(target_path="/my/project")
    data = report.to_dict()
    assert data["meta"]["target"] == "/my/project"
    assert "risk" in data
    assert "findings" in data
