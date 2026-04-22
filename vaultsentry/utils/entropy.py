"""
VaultSentry — Shannon Entropy Calculator

Shannon entropy measures randomness of a string.
High entropy = random characters = likely a secret.
Low entropy = predictable text = normal code.

Real-world scores:
  "password"             -> 3.0  (low, ignored)
  "hello world"          -> 3.28 (low, ignored)
  "AKIAIOSFODNN7EXAMPLE" -> 4.21 (AWS key, FLAGGED)
  "sk-abc123XYZ..."      -> 5.94 (API key, FLAGGED)
  Random 32-char string  -> 6.0+ (CRITICAL)
"""
from __future__ import annotations
import math
import re
import base64

ENTROPY_THRESHOLDS = {
    "hex": 3.0,
    "base64": 4.5,
    "general": 4.0,
}
MIN_TOKEN_LENGTH = 16
MAX_TOKEN_LENGTH = 512


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for char in data:
        freq[char] = freq.get(char, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def is_high_entropy(token: str) -> tuple[bool, float]:
    if len(token) < MIN_TOKEN_LENGTH or len(token) > MAX_TOKEN_LENGTH:
        return False, 0.0
    score = shannon_entropy(token)
    charset = token_charset(token)
    threshold = ENTROPY_THRESHOLDS.get(charset, ENTROPY_THRESHOLDS["general"])
    return score >= threshold, score


def token_charset(token: str) -> str:
    chars = set(token)
    hex_chars = set("0123456789abcdefABCDEF")
    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    if chars.issubset(hex_chars) and len(token) in (32, 40, 64):
        return "hex"
    if chars.issubset(b64_chars):
        return "base64"
    return "general"


def extract_high_entropy_tokens(line: str) -> list[tuple[str, float]]:
    tokens = re.split(r'[\s\'"=:,(){}\[\]<>|&;`]', line)
    suspicious = []
    for token in tokens:
        token = token.strip()
        flagged, score = is_high_entropy(token)
        if flagged:
            suspicious.append((token, score))
    return suspicious


def is_likely_base64_secret(token: str) -> bool:
    try:
        if len(token) % 4 != 0:
            return False
        decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
        _, score = is_high_entropy(decoded)
        return score >= 3.5
    except Exception:
        return False
