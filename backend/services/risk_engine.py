SEVERITY_WEIGHTS = {
    "Critical": 20,
    "High": 10,
    "Medium": 4,
    "Low": 1,
}


def deduplicate_findings(findings: list[dict]) -> list[dict]:
    """Deduplicate repeated findings by SHA-256 fingerprint."""
    seen: set[str] = set()
    unique: list[dict] = []
    for f in findings:
        fp = f["fingerprint"]
        if fp not in seen:
            seen.add(fp)
            unique.append(f)
    return unique


def calculate_security_score(findings: list[dict]) -> tuple[int, dict[str, int]]:
    """
    Heuristic project security score (0-100):
    Risk deductions = Critical*20 + High*10 + Medium*4 + Low*1
    Note: This is a heuristic indicator, not a formal security certification.
    """
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    deduction = 0
    for f in findings:
        if f.get("status") == "false_positive":
            continue
        sev = f.get("severity", "Low")
        if sev in counts:
            counts[sev] += 1
            deduction += SEVERITY_WEIGHTS[sev]
    score = max(0, 100 - deduction)
    return score, counts
