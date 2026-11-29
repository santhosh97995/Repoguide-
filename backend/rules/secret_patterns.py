import re

SECRET_PATTERNS = [
    {
        "rule_id": "SEC-001",
        "name": "Private Key Material",
        "severity": "Critical",
        "confidence": "High",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    },
    {
        "rule_id": "SEC-002",
        "name": "AWS Access Key ID",
        "severity": "Critical",
        "confidence": "High",
        "regex": re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    },
    {
        "rule_id": "SEC-003",
        "name": "GitHub Personal Access Token",
        "severity": "Critical",
        "confidence": "High",
        "regex": re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"),
    },
    {
        "rule_id": "SEC-004",
        "name": "Database URI With Embedded Password",
        "severity": "Critical",
        "confidence": "High",
        "regex": re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:([^@\s]{3,})@"),
    },
    {
        "rule_id": "SEC-005",
        "name": "Hardcoded API Key or Token Assignment",
        "severity": "High",
        "confidence": "High",
        "regex": re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|auth_token|access_token|bearer_token|client_secret|jwt_secret)\b\s*[:=]\s*["']([^"'\n]{6,})["']"""
        ),
    },
    {
        "rule_id": "SEC-006",
        "name": "Hardcoded Password Assignment",
        "severity": "High",
        "confidence": "High",
        "regex": re.compile(
            r"""(?i)\b(?:password|passwd|db_password|db_pass|admin_password|smtp_password)\b\s*[:=]\s*["']([^"'\n]{4,})["']"""
        ),
    },
    {
        "rule_id": "SEC-007",
        "name": "Generic Secret Prefix (sk- / pk_live_ / xoxb-)",
        "severity": "Critical",
        "confidence": "Medium",
        "regex": re.compile(r"\b((?:sk-[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}))\b"),
    },
]
