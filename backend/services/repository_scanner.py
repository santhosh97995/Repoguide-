import json
import os
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("GIT_PYTHON_REFRESH", "quiet")
from git import Repo
from config import settings
from database import SessionLocal
from models.db_models import Dependency, Finding, Scan
from services.ast_analyzer import analyze_python_ast
from services.bandit_scanner import run_bandit_scan
from services.config_analyzer import analyze_repository_configs
from services.dependency_scanner import scan_dependencies
from services.git_history_analyzer import scan_git_history
from services.recommendation_engine import build_recommendation
from services.risk_engine import calculate_security_score, deduplicate_findings
from services.secret_detector import scan_file_for_secrets
from utils.path_validator import is_binary_file, safe_extract_zip

LANGUAGE_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "React JSX",
    ".ts": "TypeScript",
    ".tsx": "TypeScript JSX",
    ".json": "JSON",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".html": "HTML",
    ".css": "CSS",
    ".md": "Markdown",
    ".env": "Environment",
}

ACTIVE_CANCELLATIONS: set[int] = set()


def _update_scan(db, scan: Scan, stage: str, pct: int, status: str = "running"):
    scan.current_stage = stage
    scan.progress_pct = pct
    scan.scan_status = status
    db.commit()


def _check_cancelled(db, scan: Scan) -> bool:
    if scan.id in ACTIVE_CANCELLATIONS:
        ACTIVE_CANCELLATIONS.discard(scan.id)
        scan.scan_status = "cancelled"
        scan.current_stage = "Cancelled by user"
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        return True
    return False


def execute_scan_job(
    scan_id: int,
    source_type: str,
    source_value: str,
    include_git_history: bool = False,
    git_commit_limit: int = 10,
    check_dependencies: bool = True,
    cleanup_temp: bool = False,
):
    """Execute the full multi-stage security scan in a background thread."""
    db = SessionLocal()
    temp_dir: Path | None = None
    t0 = time.perf_counter()

    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            return

        _update_scan(db, scan, "Preparing isolated workspace", 10)
        if source_type == "github":
            temp_dir = Path(tempfile.mkdtemp(prefix="repoguard_gh_"))
            # Shallow clone (hooks disabled via config) into isolated temp dir
            Repo.clone_from(
                source_value,
                str(temp_dir),
                depth=max(1, git_commit_limit) if include_git_history else 1,
                env={"GIT_TERMINAL_PROMPT": "0"},
            )
            repo_root = temp_dir
        elif source_type == "zip":
            temp_dir = Path(tempfile.mkdtemp(prefix="repoguard_zip_"))
            zip_path = Path(source_value)
            safe_extract_zip(zip_path, temp_dir)
            if cleanup_temp and zip_path.exists():
                zip_path.unlink(missing_ok=True)
            repo_root = temp_dir
        else:
            repo_root = Path(source_value)

        if _check_cancelled(db, scan):
            return

        # Stage 2: Collect supported files & identify languages
        _update_scan(db, scan, "Collecting files & identifying languages", 25)
        collected: list[tuple[Path, str]] = []
        lang_counts: dict[str, int] = {}

        for p in repo_root.rglob("*"):
            if len(collected) >= settings.MAX_FILES_PER_SCAN:
                break
            if any(part in settings.EXCLUDED_DIRS for part in p.parts):
                continue
            if p.is_symlink() or not p.is_file():
                continue
            if p.stat().st_size > settings.MAX_FILE_BYTES or is_binary_file(p):
                continue
            rel = p.relative_to(repo_root).as_posix()
            collected.append((p, rel))
            ext = p.suffix.lower() or p.name.lower()
            lang = LANGUAGE_MAP.get(ext, "Other")
            lang_counts[lang] = lang_counts.get(lang, 0) + 1

        scan.files_scanned = len(collected)
        scan.languages_json = json.dumps(lang_counts)
        db.commit()

        if _check_cancelled(db, scan):
            return

        raw_findings: list[dict] = []

        # Stage 3: Secret Detection & AST Static Analysis
        _update_scan(db, scan, "Running Secret Detection & AST Analysis", 45)
        for p, rel in collected:
            text = p.read_text(encoding="utf-8", errors="ignore")
            raw_findings.extend(scan_file_for_secrets(p, rel, text))
            if p.suffix.lower() == ".py":
                raw_findings.extend(analyze_python_ast(p, rel, text))

        if _check_cancelled(db, scan):
            return

        # Stage 4: Bandit Static Analysis & Configuration Audit
        _update_scan(db, scan, "Running Bandit & Configuration Audit", 65)
        raw_findings.extend(run_bandit_scan(repo_root))
        raw_findings.extend(analyze_repository_configs(repo_root, [r for _, r in collected]))

        if include_git_history:
            _update_scan(db, scan, "Scanning Git Commit History", 78)
            raw_findings.extend(scan_git_history(repo_root, commit_limit=git_commit_limit))

        if _check_cancelled(db, scan):
            return

        # Stage 5: Dependency Vulnerability Scan
        _update_scan(db, scan, "Checking Dependencies & Advisories", 88)
        dep_results = scan_dependencies(repo_root, check_online=check_dependencies)
        for d in dep_results:
            db.add(Dependency(scan_id=scan.id, **d))

        # Stage 6: Deduplicate, Classify Risk & Save Findings
        _update_scan(db, scan, "Classifying Risk & Generating Recommendations", 95)
        unique_findings = deduplicate_findings(raw_findings)
        score, _ = calculate_security_score(unique_findings)

        for f in unique_findings:
            db.add(Finding(
                scan_id=scan.id,
                rule_id=f["rule_id"],
                file_path=f["file_path"],
                line_number=f["line_number"],
                category=f["category"],
                severity=f["severity"],
                confidence=f["confidence"],
                description=f["description"],
                masked_evidence=f["masked_evidence"],
                recommendation=build_recommendation(f["rule_id"]),
                fingerprint=f["fingerprint"],
                commit_hash=f.get("commit_hash"),
                commit_date=f.get("commit_date"),
            ))

        scan.total_findings = len(unique_findings)
        scan.security_score = score
        scan.scan_duration = round(time.perf_counter() - t0, 2)
        scan.completed_at = datetime.now(timezone.utc)
        scan.scan_notes = (
            "Heuristic security score based on static rules. "
            "Excluded directories: node_modules, venv, .venv, __pycache__, dist, build."
        )
        _update_scan(db, scan, "Scan Complete", 100, status="completed")

    except Exception as exc:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.scan_status = "failed"
            scan.current_stage = f"Failed: {str(exc)[:140]}"
            scan.completed_at = datetime.now(timezone.utc)
            scan.scan_duration = round(time.perf_counter() - t0, 2)
            db.commit()
    finally:
        if temp_dir and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)
        db.close()
