import json
import subprocess
import sys
from pathlib import Path
from utils.masking import make_fingerprint, mask_line_evidence


def run_bandit_scan(repo_root: Path) -> list[dict]:
    """Run Bandit static analyzer safely via subprocess without executing target code."""
    py_exe = Path(sys.executable)
    bandit_exe = py_exe.parent / ("bandit.exe" if sys.platform == "win32" else "bandit")
    cmd = [str(bandit_exe)] if bandit_exe.exists() else [str(py_exe), "-m", "bandit"]
    cmd += ["-r", str(repo_root), "-f", "json", "-x", "node_modules,venv,.venv,__pycache__,dist,build"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        if not proc.stdout.strip():
            return []
        data = json.loads(proc.stdout)
    except Exception:
        return []

    findings: list[dict] = []
    sev_map = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
    for item in data.get("results", []):
        abs_file = Path(item.get("filename", ""))
        try:
            rel = abs_file.resolve().relative_to(repo_root.resolve()).as_posix()
        except Exception:
            rel = abs_file.name
        line_no = int(item.get("line_number", 1))
        rule_id = f"BANDIT-{item.get('test_id', 'B000')}"
        desc = item.get("issue_text", "Bandit static analysis finding")
        sev = sev_map.get(str(item.get("issue_severity", "LOW")).upper(), "Low")
        conf = str(item.get("issue_confidence", "Medium")).title()
        code_snip = mask_line_evidence(item.get("code", ""))
        findings.append({
            "rule_id": rule_id,
            "file_path": rel,
            "line_number": line_no,
            "category": "code_analysis",
            "severity": sev,
            "confidence": conf,
            "description": desc,
            "masked_evidence": code_snip,
            "fingerprint": make_fingerprint(rule_id, rel, line_no, desc),
        })
    return findings
