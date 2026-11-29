import subprocess
from pathlib import Path
from utils.masking import make_fingerprint, mask_line_evidence


def analyze_repository_configs(repo_root: Path, collected_rel_paths: list[str]) -> list[dict]:
    """Audit .gitignore, .env files, Dockerfiles, CORS settings, and Git-tracked sensitive files."""
    findings: list[dict] = []
    rel_set = set(collected_rel_paths)

    # 1. Check .gitignore presence & key exclusions
    gitignore_path = repo_root / ".gitignore"
    if not gitignore_path.exists():
        desc = "Missing .gitignore file; sensitive environment and build artifacts may be committed."
        findings.append({
            "rule_id": "CFG-001",
            "file_path": ".gitignore",
            "line_number": 1,
            "category": "configuration",
            "severity": "Medium",
            "confidence": "High",
            "description": desc,
            "masked_evidence": "Missing .gitignore in repository root",
            "fingerprint": make_fingerprint("CFG-001", ".gitignore", 1, desc),
        })
    else:
        gi_text = gitignore_path.read_text(encoding="utf-8", errors="ignore")
        for req in [".env", ".venv", "__pycache__", "*.pem"]:
            if req not in gi_text:
                desc = f".gitignore is missing recommended exclusion '{req}'."
                findings.append({
                    "rule_id": "CFG-002",
                    "file_path": ".gitignore",
                    "line_number": 1,
                    "category": "configuration",
                    "severity": "Low",
                    "confidence": "High",
                    "description": desc,
                    "masked_evidence": f"Missing rule: {req}",
                    "fingerprint": make_fingerprint("CFG-002", ".gitignore", 1, desc),
                })

    # 2. Check for .env or private key files present in repo
    for rel in collected_rel_paths:
        low = rel.lower()
        if low.endswith(".env") or low == ".env":
            desc = "Environment file (.env) found inside project directory; ensure it is never tracked by Git."
            findings.append({
                "rule_id": "CFG-003",
                "file_path": rel,
                "line_number": 1,
                "category": "configuration",
                "severity": "High",
                "confidence": "High",
                "description": desc,
                "masked_evidence": f"Detected {rel}",
                "fingerprint": make_fingerprint("CFG-003", rel, 1, desc),
            })

    # 3. Check if sensitive files are actually tracked by Git
    if (repo_root / ".git").exists():
        try:
            proc = subprocess.run(["git", "-C", str(repo_root), "ls-files"], capture_output=True, text=True, timeout=10)
            for tracked in proc.stdout.splitlines():
                tlow = tracked.strip().lower()
                if tlow.endswith(".env") or tlow.endswith(".pem") or tlow.endswith(".key"):
                    desc = f"Sensitive file '{tracked}' is tracked by Git! Adding it to .gitignore later will NOT remove committed history."
                    findings.append({
                        "rule_id": "CFG-004",
                        "file_path": tracked,
                        "line_number": 1,
                        "category": "configuration",
                        "severity": "Critical",
                        "confidence": "High",
                        "description": desc,
                        "masked_evidence": f"git ls-files -> {tracked}",
                        "fingerprint": make_fingerprint("CFG-004", tracked, 1, desc),
                    })
        except Exception:
            pass

    # 4. Inspect Dockerfile & CORS wildcard patterns
    for rel in rel_set:
        fp = repo_root / rel
        if not fp.exists():
            continue
        name = fp.name.lower()
        if name == "dockerfile":
            lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
            if not any(l.strip().upper().startswith("USER ") for l in lines):
                desc = "Dockerfile does not specify a non-root USER; container may run as root."
                findings.append({
                    "rule_id": "CFG-005",
                    "file_path": rel,
                    "line_number": 1,
                    "category": "configuration",
                    "severity": "Medium",
                    "confidence": "Medium",
                    "description": desc,
                    "masked_evidence": "Missing USER directive in Dockerfile",
                    "fingerprint": make_fingerprint("CFG-005", rel, 1, desc),
                })
        elif name.endswith((".py", ".js", ".ts", ".json", ".yml", ".yaml")):
            text = fp.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(text.splitlines(), start=1):
                if "allow_origins" in line and '"*"' in line or "'*'" in line and "cors" in text.lower():
                    desc = "Potentially unsafe wildcard CORS configuration ('*') detected."
                    findings.append({
                        "rule_id": "CFG-006",
                        "file_path": rel,
                        "line_number": idx,
                        "category": "configuration",
                        "severity": "Medium",
                        "confidence": "Medium",
                        "description": desc,
                        "masked_evidence": mask_line_evidence(line),
                        "fingerprint": make_fingerprint("CFG-006", rel, idx, desc),
                    })
                    break

    return findings
