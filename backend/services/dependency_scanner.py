import json
import re
from pathlib import Path
import httpx

REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:[=<>!~]+([^\s;#]+))?")


def _parse_requirements(path: Path) -> list[dict]:
    pkgs = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        m = REQ_LINE_RE.match(line)
        if m:
            pkgs.append({
                "ecosystem": "PyPI",
                "package_name": m.group(1),
                "detected_version": m.group(2) or "unspecified",
            })
    return pkgs


def _parse_package_json(path: Path) -> list[dict]:
    pkgs = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return pkgs
    for section in ("dependencies", "devDependencies"):
        for name, ver in (data.get(section) or {}).items():
            clean_ver = str(ver).lstrip("^~>=< ")
            pkgs.append({
                "ecosystem": "npm",
                "package_name": name,
                "detected_version": clean_ver or "unspecified",
            })
    return pkgs


def scan_dependencies(repo_root: Path, check_online: bool = True) -> list[dict]:
    """Parse Python/JS manifests safely (never installs packages) and query OSV advisories."""
    manifests: list[dict] = []
    req_file = repo_root / "requirements.txt"
    if req_file.exists():
        manifests.extend(_parse_requirements(req_file))
    pkg_file = repo_root / "package.json"
    if pkg_file.exists():
        manifests.extend(_parse_package_json(pkg_file))

    if not manifests:
        return []

    if not check_online:
        return [
            {
                "ecosystem": "python" if m["ecosystem"] == "PyPI" else "javascript",
                "package_name": m["package_name"],
                "detected_version": m["detected_version"],
                "advisory_id": "UNAVAILABLE",
                "severity": "Unknown",
                "fixed_version": "",
                "description": "Online vulnerability lookup disabled by scan settings.",
                "advisory_url": "",
                "status": "unavailable",
            }
            for m in manifests
        ]

    # Query OSV batch API for pinned versions
    queries = []
    for m in manifests:
        q = {"package": {"name": m["package_name"], "ecosystem": m["ecosystem"]}}
        if m["detected_version"] != "unspecified" and re.match(r"^\d", m["detected_version"]):
            q["version"] = m["detected_version"]
        queries.append(q)

    results: list[dict] = []
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            resp.raise_for_status()
            batch_res = resp.json().get("results", [])
    except Exception:
        # Mark unavailable cleanly rather than fabricating results
        return [
            {
                "ecosystem": "python" if m["ecosystem"] == "PyPI" else "javascript",
                "package_name": m["package_name"],
                "detected_version": m["detected_version"],
                "advisory_id": "UNAVAILABLE",
                "severity": "Unknown",
                "fixed_version": "",
                "description": "Trusted vulnerability database (OSV) unreachable; check incomplete.",
                "advisory_url": "",
                "status": "unavailable",
            }
            for m in manifests
        ]

    for m, res in zip(manifests, batch_res):
        vulns = res.get("vulns") or []
        eco_label = "python" if m["ecosystem"] == "PyPI" else "javascript"
        if not vulns:
            results.append({
                "ecosystem": eco_label,
                "package_name": m["package_name"],
                "detected_version": m["detected_version"],
                "advisory_id": "NONE",
                "severity": "Low",
                "fixed_version": "",
                "description": "No known advisories found in OSV for this version.",
                "advisory_url": "",
                "status": "clean",
            })
        else:
            for v in vulns[:3]:
                vid = v.get("id", "OSV-ADVISORY")
                summary = v.get("summary") or v.get("details", "Known dependency vulnerability")[:220]
                results.append({
                    "ecosystem": eco_label,
                    "package_name": m["package_name"],
                    "detected_version": m["detected_version"],
                    "advisory_id": vid,
                    "severity": "High",
                    "fixed_version": "Upgrade to latest patched release",
                    "description": summary[:260],
                    "advisory_url": f"https://osv.dev/vulnerability/{vid}",
                    "status": "vulnerable",
                })
    return results
