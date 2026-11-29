import json
import tempfile
from pathlib import Path
from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session
from config import BASE_DIR, settings
from database import get_db
from models.db_models import Dependency, Finding, Repository, Scan
from schemas.schemas import GitHubScanRequest, LocalScanRequest
from services.repository_scanner import ACTIVE_CANCELLATIONS, execute_scan_job
from utils.path_validator import validate_github_url, validate_local_directory

router = APIRouter(prefix="/api/scans", tags=["Repository Scanner"])


def _create_scan_record(db: Session, repo_name: str, source_type: str, repo_url: str | None = None) -> Scan:
    repo = Repository(repository_name=repo_name, source_type=source_type, repository_url=repo_url)
    db.add(repo)
    db.commit()
    db.refresh(repo)

    scan = Scan(repository_id=repo.id, scan_status="queued", current_stage="Queued", progress_pct=0)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


@router.post("/github")
def start_github_scan(payload: GitHubScanRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    clean_url = validate_github_url(payload.repository_url)
    repo_name = clean_url.rstrip(".git").split("/")[-1]
    scan = _create_scan_record(db, repo_name, "github", clean_url)
    background_tasks.add_task(
        execute_scan_job, scan.id, "github", clean_url,
        payload.include_git_history, payload.git_commit_limit, payload.check_dependencies
    )
    return {"scan_id": scan.id, "status": scan.scan_status, "repository_name": repo_name}


@router.post("/local")
def start_local_scan(payload: LocalScanRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    folder = validate_local_directory(payload.folder_path)
    scan = _create_scan_record(db, folder.name, "local", str(folder))
    background_tasks.add_task(
        execute_scan_job, scan.id, "local", str(folder),
        payload.include_git_history, payload.git_commit_limit, payload.check_dependencies
    )
    return {"scan_id": scan.id, "status": scan.scan_status, "repository_name": folder.name}


@router.post("/upload")
async def start_zip_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    include_git_history: bool = Form(False),
    check_dependencies: bool = Form(True),
    db: Session = Depends(get_db),
):
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip project archives are supported.")
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Uploaded ZIP file is empty.")
    if len(raw) > settings.MAX_ZIP_BYTES:
        raise HTTPException(status_code=413, detail="ZIP archive exceeds 50 MB size limit.")

    tmp_zip = Path(tempfile.gettempdir()) / f"repoguard_upload_{Path(file.filename).name}"
    tmp_zip.write_bytes(raw)
    repo_name = Path(file.filename).stem
    scan = _create_scan_record(db, repo_name, "zip", file.filename)
    background_tasks.add_task(
        execute_scan_job, scan.id, "zip", str(tmp_zip),
        include_git_history, 10, check_dependencies, True
    )
    return {"scan_id": scan.id, "status": scan.scan_status, "repository_name": repo_name}


@router.post("/demo")
def start_demo_scan(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    demo_dir = BASE_DIR.parent / "sample_repository" / "insecure_app"
    if not demo_dir.exists():
        raise HTTPException(status_code=404, detail="Sample demonstration repository not found.")
    scan = _create_scan_record(db, "sample_insecure_app (Demo)", "demo", str(demo_dir))
    background_tasks.add_task(execute_scan_job, scan.id, "local", str(demo_dir), False, 10, True)
    return {"scan_id": scan.id, "status": scan.scan_status, "repository_name": "sample_insecure_app (Demo)"}


@router.get("/{scan_id}/status")
def get_scan_status(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {
        "scan_id": scan.id,
        "repository_name": scan.repository.repository_name,
        "scan_status": scan.scan_status,
        "current_stage": scan.current_stage,
        "progress_pct": scan.progress_pct,
        "files_scanned": scan.files_scanned,
        "total_findings": scan.total_findings,
        "security_score": scan.security_score,
        "scan_duration": scan.scan_duration,
    }


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    ACTIVE_CANCELLATIONS.add(scan_id)
    if scan.scan_status in ("queued", "running"):
        scan.scan_status = "cancelled"
        scan.current_stage = "Cancelled by user"
        db.commit()
    return {"scan_id": scan_id, "scan_status": scan.scan_status}


def _serialize_finding(f: Finding) -> dict:
    try:
        rec = json.loads(f.recommendation) if f.recommendation else {}
    except Exception:
        rec = {}
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "rule_id": f.rule_id,
        "file_path": f.file_path,
        "line_number": f.line_number,
        "category": f.category,
        "severity": f.severity,
        "confidence": f.confidence,
        "description": f.description,
        "masked_evidence": f.masked_evidence,
        "recommendation": rec,
        "status": f.status,
        "commit_hash": f.commit_hash,
        "commit_date": f.commit_date,
        "detected_at": f.detected_at,
    }


@router.get("/{scan_id}/results")
def get_scan_results(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    deps = db.query(Dependency).filter(Dependency.scan_id == scan_id).all()
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        if f.status != "false_positive" and f.severity in sev_counts:
            sev_counts[f.severity] += 1

    return {
        "scan_id": scan.id,
        "repository_name": scan.repository.repository_name,
        "source_type": scan.repository.source_type,
        "scan_status": scan.scan_status,
        "files_scanned": scan.files_scanned,
        "total_findings": len(findings),
        "security_score": scan.security_score,
        "severity_counts": sev_counts,
        "languages": json.loads(scan.languages_json or "{}"),
        "scan_duration": scan.scan_duration,
        "scan_notes": scan.scan_notes,
        "started_at": scan.started_at,
        "findings": [_serialize_finding(f) for f in findings],
        "dependencies": [
            {
                "id": d.id, "ecosystem": d.ecosystem, "package_name": d.package_name,
                "detected_version": d.detected_version, "advisory_id": d.advisory_id,
                "severity": d.severity, "fixed_version": d.fixed_version,
                "description": d.description, "advisory_url": d.advisory_url, "status": d.status,
            }
            for d in deps
        ],
    }


@router.get("/{scan_id}/secrets")
def get_scan_secrets(scan_id: int, db: Session = Depends(get_db)):
    return [_serialize_finding(f) for f in db.query(Finding).filter(Finding.scan_id == scan_id, Finding.category == "secret").all()]


@router.get("/{scan_id}/code-analysis")
def get_scan_code_analysis(scan_id: int, db: Session = Depends(get_db)):
    return [_serialize_finding(f) for f in db.query(Finding).filter(Finding.scan_id == scan_id, Finding.category == "code_analysis").all()]


@router.get("/{scan_id}/configuration")
def get_scan_configuration(scan_id: int, db: Session = Depends(get_db)):
    return [_serialize_finding(f) for f in db.query(Finding).filter(Finding.scan_id == scan_id, Finding.category == "configuration").all()]


@router.get("/{scan_id}/git-history")
def get_scan_git_history(scan_id: int, db: Session = Depends(get_db)):
    return [_serialize_finding(f) for f in db.query(Finding).filter(Finding.scan_id == scan_id, Finding.category == "git_history").all()]


@router.get("/{scan_id}/dependencies")
def get_scan_dependencies(scan_id: int, db: Session = Depends(get_db)):
    deps = db.query(Dependency).filter(Dependency.scan_id == scan_id).all()
    return [
        {
            "id": d.id, "ecosystem": d.ecosystem, "package_name": d.package_name,
            "detected_version": d.detected_version, "advisory_id": d.advisory_id,
            "severity": d.severity, "fixed_version": d.fixed_version,
            "description": d.description, "advisory_url": d.advisory_url, "status": d.status,
        }
        for d in deps
    ]
