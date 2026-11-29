import csv
import io
import json
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def generate_json_report(scan_data: dict) -> str:
    return json.dumps(scan_data, indent=2, default=str)


def generate_csv_report(scan_data: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Rule ID", "Category", "Severity", "File", "Line", "Status", "Description", "Masked Evidence"])
    for f in scan_data.get("findings", []):
        writer.writerow([
            f["id"], f["rule_id"], f["category"], f["severity"],
            f["file_path"], f["line_number"], f["status"],
            f["description"], f["masked_evidence"],
        ])
    return buf.getvalue()


def generate_pdf_report(scan_data: dict) -> bytes:
    """Generate a masked PDF security audit report using ReportLab."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    w, h = letter
    y = h - 48

    def line(text: str, font="Helvetica", size=10, step=15):
        nonlocal y
        if y < 55:
            c.showPage()
            y = h - 48
        c.setFont(font, size)
        c.drawString(44, y, text[:105])
        y -= step

    line("RepoGuard - Automated Source Code Security Report", "Helvetica-Bold", 15, 22)
    line("Tagline: Scan. Detect. Protect. | Heuristic Project Security Indicator", "Helvetica-Oblique", 9, 18)
    line(f"Repository: {scan_data['repository_name']} ({scan_data['source_type']})", "Helvetica-Bold", 10, 15)
    line(f"Scan Date: {scan_data['started_at']}  |  Duration: {scan_data['scan_duration']}s  |  Files: {scan_data['files_scanned']}", "Helvetica", 10, 15)
    line(f"Heuristic Security Score: {scan_data['security_score']}/100  |  Total Findings: {scan_data['total_findings']}", "Helvetica-Bold", 11, 20)

    sev = scan_data.get("severity_counts", {})
    line(f"Severity Distribution -> Critical: {sev.get('Critical', 0)}, High: {sev.get('High', 0)}, Medium: {sev.get('Medium', 0)}, Low: {sev.get('Low', 0)}", "Helvetica", 10, 20)
    line("Detailed Security Findings (Credentials Masked):", "Helvetica-Bold", 12, 18)

    for f in scan_data.get("findings", [])[:60]:
        line(f"[{f['severity']}] {f['rule_id']} - {f['file_path']}:{f['line_number']} ({f['status']})", "Helvetica-Bold", 9.5, 13)
        line(f"  Issue: {f['description']}", "Helvetica", 9, 12)
        if f.get("masked_evidence"):
            line(f"  Evidence: {f['masked_evidence']}", "Courier", 8.5, 14)

    line("", "Helvetica", 9, 10)
    line("Disclaimer: Security Score is a heuristic indicator, not a formal security certification.", "Helvetica-Oblique", 8.5, 12)
    line("Scan Limitations: Static rules cannot guarantee zero vulnerabilities; rotate any genuine exposed secrets.", "Helvetica-Oblique", 8.5, 12)
    c.save()
    return buf.getvalue()
