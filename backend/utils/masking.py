import hashlib
import math
import re

PLACEHOLDER_TOKENS = {
    "example", "placeholder", "changeme", "your_api_key", "your-api-key",
    "replace_me", "dummy", "test_key", "sample", "xxxx", "****", "none", "null"
}


def is_placeholder_value(val: str) -> bool:
    """Identify obvious placeholder/test values to reduce false positives."""
    low = val.strip().strip('"').strip("'").lower()
    if len(low) < 4:
        return True
    if any(tok in low for tok in PLACEHOLDER_TOKENS):
        return True
    if set(low) <= {"*", "x", "0", "-"}:
        return True
    return False


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string to spot high-randomness tokens."""
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def mask_secret_value(secret: str) -> str:
    """Never expose or store full credentials; mask sensitive value safely."""
    s = secret.strip()
    if len(s) <= 4:
        return "****"
    return s[:2] + "*" * min(12, len(s) - 2)


def mask_line_evidence(line: str, secret_val: str | None = None) -> str:
    """Mask any credential inside a source code line before storing/displaying."""
    cleaned = line.strip()
    if secret_val and secret_val in cleaned:
        cleaned = cleaned.replace(secret_val, mask_secret_value(secret_val))
    else:
        # Generic assignment masking fallback
        cleaned = re.sub(
            r'(["\'])([^"\']{4,})(["\'])',
            lambda m: f'{m.group(1)}********{m.group(3)}',
            cleaned,
        )
    return cleaned[:220]


def make_fingerprint(rule_id: str, file_path: str, line_number: int, description: str) -> str:
    """Create a deterministic SHA-256 fingerprint for deduplicating repeated findings."""
    raw = f"{rule_id}|{file_path}|{line_number}|{description}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
