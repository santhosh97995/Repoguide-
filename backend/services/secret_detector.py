from pathlib import Path
from rules.secret_patterns import SECRET_PATTERNS
from utils.masking import is_placeholder_value, make_fingerprint, mask_line_evidence, shannon_entropy


def scan_file_for_secrets(file_path: Path, rel_path: str, text: str) -> list[dict]:
    """Scan a single text file line-by-line using regex and entropy checks without storing raw secrets."""
    findings: list[dict] = []
    lines = text.splitlines()

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        for pat in SECRET_PATTERNS:
            match = pat["regex"].search(line)
            if not match:
                continue

            secret_val = match.group(1) if match.lastindex else match.group(0)
            is_test_val = is_placeholder_value(secret_val)
            # Downgrade obvious placeholders/test values to Low & label as potential/placeholder
            severity = "Low" if is_test_val else pat["severity"]
            confidence = "Low" if is_test_val else pat["confidence"]
            desc = (
                f"Potential placeholder/test {pat['name']} detected"
                if is_test_val
                else f"Potential {pat['name']} exposure detected"
            )
            if not is_test_val and len(secret_val) >= 16 and shannon_entropy(secret_val) >= 3.5:
                confidence = "High"

            findings.append({
                "rule_id": pat["rule_id"],
                "file_path": rel_path,
                "line_number": line_no,
                "category": "secret",
                "severity": severity,
                "confidence": confidence,
                "description": desc,
                "masked_evidence": mask_line_evidence(line, secret_val),
                "fingerprint": make_fingerprint(pat["rule_id"], rel_path, line_no, desc),
            })
            break  # One primary secret finding per line

    return findings
