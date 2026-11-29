import os
from pathlib import Path

os.environ.setdefault("GIT_PYTHON_REFRESH", "quiet")
from git import Repo
from rules.secret_patterns import SECRET_PATTERNS
from utils.masking import is_placeholder_value, make_fingerprint, mask_line_evidence


def scan_git_history(repo_root: Path, commit_limit: int = 10) -> list[dict]:
    """Read-only scan of recent Git commits for secrets removed from HEAD but present in history."""
    if not (repo_root / ".git").exists():
        return []

    findings: list[dict] = []
    try:
        repo = Repo(str(repo_root))
        commits = list(repo.iter_commits(max_count=max(1, min(commit_limit, 25))))
    except Exception:
        return []

    for commit in commits:
        c_hash = commit.hexsha[:8]
        c_date = commit.committed_datetime.strftime("%Y-%m-%d %H:%M")
        if not commit.parents:
            continue
        try:
            diffs = commit.diff(commit.parents[0], create_patch=True)
        except Exception:
            continue

        for diff in diffs:
            fpath = diff.b_path or diff.a_path or "unknown"
            try:
                patch_text = diff.diff.decode("utf-8", errors="ignore")
            except Exception:
                continue

            for line in patch_text.splitlines():
                if not line.startswith("+") or line.startswith("+++"):
                    continue
                content = line[1:]
                for pat in SECRET_PATTERNS:
                    m = pat["regex"].search(content)
                    if not m:
                        continue
                    secret_val = m.group(1) if m.lastindex else m.group(0)
                    if is_placeholder_value(secret_val):
                        continue
                    desc = f"Historical {pat['name']} found in commit {c_hash}; rotate secret before history cleanup."
                    findings.append({
                        "rule_id": f"GIT-{pat['rule_id']}",
                        "file_path": fpath,
                        "line_number": 1,
                        "category": "git_history",
                        "severity": pat["severity"],
                        "confidence": "High",
                        "description": desc,
                        "masked_evidence": mask_line_evidence(content, secret_val),
                        "fingerprint": make_fingerprint(f"GIT-{pat['rule_id']}", fpath, 1, c_hash),
                        "commit_hash": c_hash,
                        "commit_date": c_date,
                    })
                    break
    return findings
