from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session
from database import get_db
from routes.scanner import get_scan_results
from services.report_generator import generate_csv_report, generate_json_report, generate_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Security Reports"])


@router.get("/{scan_id}/json")
def export_json(scan_id: int, db: Session = Depends(get_db)):
    data = get_scan_results(scan_id, db)
    return Response(
        content=generate_json_report(data),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=repoguard_scan_{scan_id}.json"},
    )


@router.get("/{scan_id}/csv")
def export_csv(scan_id: int, db: Session = Depends(get_db)):
    data = get_scan_results(scan_id, db)
    return Response(
        content=generate_csv_report(data),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=repoguard_scan_{scan_id}.csv"},
    )


@router.get("/{scan_id}/pdf")
def export_pdf(scan_id: int, db: Session = Depends(get_db)):
    data = get_scan_results(scan_id, db)
    pdf_bytes = generate_pdf_report(data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=repoguard_scan_{scan_id}.pdf"},
    )
