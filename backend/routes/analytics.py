from collections import Counter
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from config import settings
from database import get_db
from models.db_models import AppSetting, Finding, Repository, Scan
from routes.scanner import _serialize_finding
from schemas.schemas import SettingUpdateRequest

router = APIRouter(prefix="/api", tags=["System & Dashboard"])


@router.get("/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME, "tagline": settings.APP_TAGLINE}


@router.get("/dashboard")
def get_dashboard(db: Session = Depends(get_db)):
    total_repos = db.query(Repository).count()
    scans = db.query(Scan).order_by(Scan.id.desc()).all()
    latest = scans[0] if scans else None

    findings = db.query(Finding).all()
    active_findings = [f for f in findings if f.status != "false_positive"]
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    cat_counts = Counter()
    file_counts = Counter()

    for f in active_findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1
        cat_counts[f.category] += 1
        file_counts[f.file_path] += 1

    total_files = sum(s.files_scanned for s in scans)
    score_trend = [
        {"scan": f"#{s.id}", "repo": s.repository.repository_name, "score": s.security_score}
        for s in reversed(scans[:10])
    ]
    most_affected = [{"file": k, "count": v} for k, v in file_counts.most_common(6)]
    recent = [_serialize_finding(f) for f in db.query(Finding).order_by(Finding.id.desc()).limit(10).all()]

    return {
        "summary": {
            "total_repositories_scanned": total_repos,
            "total_files_analyzed": total_files,
            "total_findings": len(active_findings),
            "critical_findings": sev_counts["Critical"],
            "high_findings": sev_counts["High"],
            "medium_findings": sev_counts["Medium"],
            "low_findings": sev_counts["Low"],
            "latest_security_score": latest.security_score if latest else None,
            "latest_scan_status": latest.scan_status if latest else "none",
            "latest_scan_duration": latest.scan_duration if latest else 0.0,
            "latest_scan_id": latest.id if latest else None,
        },
        "severity_distribution": [{"name": k, "value": v} for k, v in sev_counts.items()],
        "category_distribution": [{"category": k, "count": v} for k, v in cat_counts.items()],
        "score_trend": score_trend,
        "most_affected_files": most_affected,
        "recent_findings": recent,
    }


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)):
    rows = db.query(AppSetting).all()
    return {r.setting_name: r.setting_value for r in rows}


@router.put("/settings")
def update_setting(payload: SettingUpdateRequest, db: Session = Depends(get_db)):
    row = db.query(AppSetting).filter(AppSetting.setting_name == payload.setting_name).first()
    if row:
        row.setting_value = payload.setting_value
    else:
        db.add(AppSetting(setting_name=payload.setting_name, setting_value=payload.setting_value))
    db.commit()
    return {"setting_name": payload.setting_name, "setting_value": payload.setting_value}
