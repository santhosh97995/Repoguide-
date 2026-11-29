import asyncio
import os
import sys
import zipfile
from pathlib import Path
import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["DATABASE_URL"] = f"sqlite:///{(Path(__file__).resolve().parent / 'test_repoguard.db').as_posix()}"

from database import Base, engine
from main import app
from services.ast_analyzer import analyze_python_ast
from services.config_analyzer import analyze_repository_configs
from services.dependency_scanner import scan_dependencies
from services.report_generator import generate_csv_report, generate_json_report, generate_pdf_report
from services.risk_engine import calculate_security_score, deduplicate_findings
from services.secret_detector import scan_file_for_secrets
from utils.masking import is_placeholder_value, mask_secret_value
from utils.path_validator import safe_extract_zip, validate_github_url

Base.metadata.drop_all(bind=engine)
Base.metadata.create_all(bind=engine)


def test_url_and_zip_slip_validation(tmp_path: Path):
    assert validate_github_url("https://github.com/owner/repo") == "https://github.com/owner/repo.git"
    with pytest.raises(Exception):
        validate_github_url("http://127.0.0.1:8080/internal")

    evil_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../evil.txt", "bad")
    with pytest.raises(Exception):
        safe_extract_zip(evil_zip, tmp_path / "out")


def test_secret_masking_and_placeholders():
    raw_secret = "ghp_RealLookingToken9876543210abcdef"
    masked = mask_secret_value(raw_secret)
    assert raw_secret not in masked
    assert is_placeholder_value("example-secret-key") is True
    assert is_placeholder_value(raw_secret) is False

    findings = scan_file_for_secrets(Path("cfg.py"), "cfg.py", f'API_KEY = "{raw_secret}"\n')
    assert len(findings) == 1
    assert raw_secret not in findings[0]["masked_evidence"]


def test_ast_config_deps_and_risk_score(tmp_path: Path):
    sample_py = "eval('1+1')\nDEBUG = True\n"
    (tmp_path / "a.py").write_text(sample_py, encoding="utf-8")
    ast_f = analyze_python_ast(tmp_path / "a.py", "a.py", sample_py)
    assert len(ast_f) == 2

    cfg_f = analyze_repository_configs(tmp_path, ["a.py"])
    assert any(f["rule_id"] == "CFG-001" for f in cfg_f)

    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    deps = scan_dependencies(tmp_path, check_online=False)
    assert deps[0]["status"] == "unavailable"

    dup = deduplicate_findings(ast_f + ast_f)
    assert len(dup) == 2
    score, counts = calculate_security_score(dup)
    assert score == 100 - (10 + 4)
    assert counts["High"] == 1 and counts["Medium"] == 1


def test_reports_and_api_end_to_end():
    sample_report = {
        "repository_name": "demo_repo",
        "source_type": "local",
        "started_at": "2026-11-29",
        "scan_duration": 0.4,
        "files_scanned": 3,
        "security_score": 70,
        "total_findings": 1,
        "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0},
        "findings": [{
            "id": 1, "rule_id": "SEC-005", "category": "secret", "severity": "High",
            "file_path": "config.py", "line_number": 1, "status": "open",
            "description": "Potential API key", "masked_evidence": 'API_KEY = "********"',
        }],
    }
    assert "demo_repo" in generate_json_report(sample_report)
    assert "SEC-005" in generate_csv_report(sample_report)
    assert generate_pdf_report(sample_report).startswith(b"%PDF")

    async def _api_checks():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r = await client.get("/api/health")
            assert r.status_code == 200
            assert r.json()["app"] == "RepoGuard"

            demo = await client.post("/api/scans/demo")
            assert demo.status_code == 200
            scan_id = demo.json()["scan_id"]

            # Wait briefly for background scan task
            for _ in range(25):
                st = (await client.get(f"/api/scans/{scan_id}/status")).json()
                if st["scan_status"] == "completed":
                    break
                await asyncio.sleep(0.3)

            res = await client.get(f"/api/scans/{scan_id}/results")
            assert res.status_code == 200
            assert res.json()["total_findings"] >= 5

            dash = await client.get("/api/dashboard")
            assert dash.status_code == 200
            assert dash.json()["summary"]["total_repositories_scanned"] >= 1

            pdf_r = await client.get(f"/api/reports/{scan_id}/pdf")
            assert pdf_r.status_code == 200
            assert pdf_r.content.startswith(b"%PDF")

    asyncio.run(_api_checks())
