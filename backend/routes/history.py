from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from database import get_db
from models.db_models import Finding, Scan
from routes.scanner import _serialize_finding

router = APIRouter(prefix="/api/history", tags=["Scan History"])


@router.get("")
def list_history(db: Session = Depends(get_db)):
    scans = db.query(Scan).order_by(Scan.id.desc()).all()
    items = []
    for s in scans:
        sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for f in s.findings:
            if f.status != "false_positive" and f.severity in sev:
                sev[f.severity] += 1
        items.append({
            "scan_id": s.id,
            "repository_id": s.repository_id,
            "repository_name": s.repository.repository_name,
            "source_type": s.repository.source_type,
            "scan_status": s.scan_status,
            "security_score": s.security_score,
            "total_findings": s.total_findings,
            "files_scanned": s.files_scanned,
            "scan_duration": s.scan_duration,
            "severity_distribution": sev,
            "started_at": s.started_at,
        })
    return items


@router.delete("/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    db.delete(scan)
    db.commit()
    return {"deleted": scan_id}


@router.get("/compare")
def compare_scans(scan_a: int = Query(...), scan_b: int = Query(...), db: Session = Depends(get_db)):
    sa = db.query(Scan).filter(Scan.id == scan_a).first()
    sb = db.query(Scan).filter(Scan.id == scan_b).first()
    if not sa or not sb:
        raise HTTPException(status_code=404, detail="One or both scan IDs not found.")

    fa = {f.fingerprint: f for f in db.query(Finding).filter(Finding.scan_id == scan_a).all()}
    fb = {f.fingerprint: f for f in db.query(Finding).filter(Finding.scan_id == scan_b).all()}

    new_fps = set(fb.keys()) - set(fa.keys())
    resolved_fps = set(fa.keys()) - set(fb.keys())
    unchanged_fps = set(fa.keys()) & set(fb.keys())

    return {
        "scan_a": {"id": sa.id, "score": sa.security_score, "repo": sa.repository.repository_name},
        "scan_b": {"id": sb.id, "score": sb.security_score, "repo": sb.repository.repository_name},
        "score_delta": sb.security_score - sa.security_score,
        "newly_detected": [_serialize_finding(fb[k]) for k in new_fps],
        "resolved": [_serialize_finding(fa[k]) for k in resolved_fps],
        "unchanged_count": len(unchanged_fps),
    }
