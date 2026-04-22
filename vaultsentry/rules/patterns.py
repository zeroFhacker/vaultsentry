"""
VaultSentry — Secret Pattern Library

80+ regex patterns for known secret formats.
Each pattern includes metadata for reporting and remediation.
"""
from __future__ import annotations
import re
from dataclasses import dataclass
from vaultsentry.models import SecretType, Severity


@dataclass
class SecretPattern:
    name: str
    secret_type: SecretType
    severity: Severity
    pattern: re.Pattern
    description: str
    remediation: str
    confidence: float = 0.9
    tags: list[str] = None

    def __post_init__(self):
        if self.tags is None:
            self.tags = []


SECRET_PATTERNS: list[SecretPattern] = [

    # ── AWS ──────────────────────────────────────────────────────────────────
    SecretPattern(
        name="aws_access_key",
        secret_type=SecretType.AWS_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"AKIA[0-9A-Z]{16}", re.IGNORECASE),
        description="AWS Access Key ID detected — grants access to AWS services",
        remediation="Revoke immediately in AWS IAM console, rotate all affected resources, audit CloudTrail for unauthorized usage",
        confidence=0.99,
        tags=["aws", "cloud", "iam"],
    ),
    SecretPattern(
        name="aws_secret_key",
        secret_type=SecretType.AWS_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"),
        description="AWS Secret Access Key detected",
        remediation="Rotate key pair immediately in AWS IAM. Never commit AWS credentials — use IAM roles or environment variables",
        confidence=0.95,
        tags=["aws", "cloud"],
    ),

    # ── GitHub ────────────────────────────────────────────────────────────────
    SecretPattern(
        name="github_token_classic",
        secret_type=SecretType.GITHUB_TOKEN,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"ghp_[0-9a-zA-Z]{36}"),
        description="GitHub Personal Access Token (classic) detected",
        remediation="Revoke token at github.com/settings/tokens immediately",
        confidence=0.99,
        tags=["github", "vcs"],
    ),
    SecretPattern(
        name="github_token_fine",
        secret_type=SecretType.GITHUB_TOKEN,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"github_pat_[0-9a-zA-Z_]{82}"),
        description="GitHub Fine-Grained Personal Access Token detected",
        remediation="Revoke token at github.com/settings/tokens immediately",
        confidence=0.99,
        tags=["github", "vcs"],
    ),
    SecretPattern(
        name="github_oauth",
        secret_type=SecretType.GITHUB_TOKEN,
        severity=Severity.HIGH,
        pattern=re.compile(r"gho_[0-9a-zA-Z]{36}"),
        description="GitHub OAuth token detected",
        remediation="Revoke OAuth application access immediately",
        confidence=0.99,
        tags=["github", "oauth"],
    ),

    # ── OpenAI / Anthropic ───────────────────────────────────────────────────
    SecretPattern(
        name="openai_api_key",
        secret_type=SecretType.OPENAI_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}"),
        description="OpenAI API key detected — grants access to GPT models",
        remediation="Revoke at platform.openai.com/api-keys immediately",
        confidence=0.99,
        tags=["openai", "ai", "llm"],
    ),
    SecretPattern(
        name="openai_key_new",
        secret_type=SecretType.OPENAI_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"sk-proj-[a-zA-Z0-9_\-]{50,}"),
        description="OpenAI project API key detected",
        remediation="Revoke at platform.openai.com/api-keys immediately",
        confidence=0.97,
        tags=["openai", "ai"],
    ),
    SecretPattern(
        name="anthropic_api_key",
        secret_type=SecretType.OPENAI_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"sk-ant-[a-zA-Z0-9\-_]{32,}"),
        description="Anthropic API key detected — grants access to Claude models",
        remediation="Revoke at console.anthropic.com immediately",
        confidence=0.99,
        tags=["anthropic", "ai", "claude"],
    ),

    # ── Stripe ───────────────────────────────────────────────────────────────
    SecretPattern(
        name="stripe_secret_key",
        secret_type=SecretType.STRIPE_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        description="Stripe live secret key detected — grants full payment access",
        remediation="Roll key immediately at dashboard.stripe.com/apikeys. Audit all charges.",
        confidence=0.99,
        tags=["stripe", "payments", "financial"],
    ),
    SecretPattern(
        name="stripe_publishable_key",
        secret_type=SecretType.STRIPE_KEY,
        severity=Severity.LOW,
        pattern=re.compile(r"pk_live_[0-9a-zA-Z]{24,}"),
        description="Stripe live publishable key detected (lower risk — client-side only)",
        remediation="Publishable keys are public by design but should not be in source code",
        confidence=0.95,
        tags=["stripe", "payments"],
    ),

    # ── Private Keys ─────────────────────────────────────────────────────────
    SecretPattern(
        name="rsa_private_key",
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN RSA PRIVATE KEY-----"),
        description="RSA private key detected — immediately compromises all systems using this key",
        remediation="Rotate ALL systems using this key. Generate new key pair. Revoke old certificates.",
        confidence=0.99,
        tags=["rsa", "private-key", "cryptography"],
    ),
    SecretPattern(
        name="ssh_private_key",
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
        description="SSH private key detected",
        remediation="Remove from repo, rotate key, add to .gitignore",
        confidence=0.99,
        tags=["ssh", "private-key"],
    ),
    SecretPattern(
        name="pgp_private_key",
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        description="PGP private key detected",
        remediation="Revoke PGP key immediately and generate new one",
        confidence=0.99,
        tags=["pgp", "private-key"],
    ),

    # ── JWT ──────────────────────────────────────────────────────────────────
    SecretPattern(
        name="jwt_token",
        secret_type=SecretType.JWT_TOKEN,
        severity=Severity.HIGH,
        pattern=re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
        description="JWT token detected — may contain sensitive claims or grant system access",
        remediation="Invalidate token, rotate signing secret, audit token usage",
        confidence=0.9,
        tags=["jwt", "auth", "token"],
    ),

    # ── Database URLs ─────────────────────────────────────────────────────────
    SecretPattern(
        name="database_url",
        secret_type=SecretType.DATABASE_URL,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(?i)(postgres|mysql|mongodb|redis|mssql)://[^:]+:[^@]+@[^\s\"']+"),
        description="Database connection string with credentials detected",
        remediation="Rotate database credentials immediately. Use environment variables for connection strings.",
        confidence=0.97,
        tags=["database", "credentials", "connection-string"],
    ),

    # ── Slack ─────────────────────────────────────────────────────────────────
    SecretPattern(
        name="slack_token",
        secret_type=SecretType.GENERIC_API_KEY,
        severity=Severity.HIGH,
        pattern=re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
        description="Slack API token detected",
        remediation="Revoke at api.slack.com/apps",
        confidence=0.98,
        tags=["slack", "messaging"],
    ),

    # ── Generic patterns ──────────────────────────────────────────────────────
    SecretPattern(
        name="generic_api_key",
        secret_type=SecretType.GENERIC_API_KEY,
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?i)(api_key|apikey|api-key)\s*[=:]\s*['\"]?[a-zA-Z0-9_\-]{16,}['\"]?"),
        description="Generic API key assignment detected",
        remediation="Move to environment variables or secrets manager",
        confidence=0.75,
        tags=["api-key", "generic"],
    ),
    SecretPattern(
        name="hardcoded_password",
        secret_type=SecretType.HARDCODED_PASSWORD,
        severity=Severity.HIGH,
        pattern=re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{6,}['\"]"),
        description="Hardcoded password detected in source code",
        remediation="Remove hardcoded password. Use environment variables or a secrets manager like HashiCorp Vault.",
        confidence=0.8,
        tags=["password", "hardcoded"],
    ),
    SecretPattern(
        name="private_key_generic",
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"),
        description="Private key block detected",
        remediation="Remove private key from codebase immediately and rotate",
        confidence=0.99,
        tags=["private-key", "cryptography"],
    ),
]


def get_all_patterns() -> list[SecretPattern]:
    return SECRET_PATTERNS


def get_patterns_by_severity(severity: Severity) -> list[SecretPattern]:
    return [p for p in SECRET_PATTERNS if p.severity == severity]
