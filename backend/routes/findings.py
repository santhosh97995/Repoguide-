from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from database import get_db
from models.db_models import Finding, Scan
from routes.scanner import _serialize_finding
from schemas.schemas import FindingStatusUpdate
from services.risk_engine import calculate_security_score

router = APIRouter(prefix="/api/findings", tags=["Security Findings"])


@router.get("")
def list_findings(
    scan_id: int | None = None,
    severity: str | None = None,
    category: str | None = None,
    status: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    q = db.query(Finding)
    if scan_id is not None:
        q = q.filter(Finding.scan_id == scan_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    if category:
        q = q.filter(Finding.category == category)
    if status:
        q = q.filter(Finding.status == status)

    total = q.count()
    items = q.order_by(Finding.id.desc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [_serialize_finding(f) for f in items]}


@router.get("/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return _serialize_finding(f)


@router.patch("/{finding_id}/status")
def update_finding_status(finding_id: int, payload: FindingStatusUpdate, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    f.status = payload.status
    db.commit()

    # Recalculate heuristic security score when marking false_positive / resolved
    scan = db.query(Scan).filter(Scan.id == f.scan_id).first()
    if scan:
        all_f = db.query(Finding).filter(Finding.scan_id == scan.id).all()
        score, _ = calculate_security_score([{"severity": x.severity, "status": x.status} for x in all_f])
        scan.security_score = score
        db.commit()

    return {"id": f.id, "status": f.status, "updated_security_score": scan.security_score if scan else None}
