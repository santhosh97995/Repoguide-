# RepoGuard — Automated Source Code Security and Sensitive Information Detection System Using Python

**Tagline:** Scan. Detect. Protect.

## 1. Abstract
**RepoGuard** is a local-first cybersecurity auditing platform designed to analyze authorized GitHub repositories, local project folders, and ZIP archives for accidentally exposed credentials, insecure Python coding patterns, configuration weaknesses, vulnerable dependencies, and historical Git secret leaks—without executing untrusted repository code or requiring paid AI APIs.

## 2. Problem Statement
Developers frequently commit `.env` files, hardcoded API keys, `DEBUG = True` flags, or unsafe constructs (`eval()`, `subprocess(..., shell=True)`, `verify=False`, f-string SQL) into source repositories. Manual code reviews miss subtle exposures and historical Git commits.

## 3. Existing vs. Proposed System
- **Existing System:** Fragmented CLI tools (separate secret scanners, linters, and dependency checkers) with steep setup and raw terminal output.
- **Proposed System (RepoGuard):** Unified full-stack dashboard combining Regex + Entropy Secret Detection, Python AST + Bandit Static Analysis, Configuration Auditing, OSV Dependency Scanning, Git History Inspection, Heuristic Risk Scoring, and PDF/JSON/CSV Reporting.

## 4. System Architecture
```text
User -> React + Vite + Tailwind Frontend -> FastAPI REST API -> Repository Scanner
     -> [Secret Detector | AST + Bandit | Config Audit | Dependency Scanner | Git History]
     -> Risk Classification & Recommendations -> SQLite Database -> Security Dashboard & Reports
```

## 5. Technology Stack
- **Frontend:** React.js, Vite, Tailwind CSS, Lucide React, Recharts, Axios, Framer Motion
- **Backend:** Python 3.14, FastAPI, Uvicorn, Pydantic, SQLAlchemy (SQLite)
- **Security Engine:** Regex, Python `ast`, GitPython, Bandit, `pip-audit`/OSV advisories, `pathlib`, `hashlib`
- **Reporting:** ReportLab (PDF), JSON, CSV

## 6. Setup & Run Instructions
### Backend
```bash
cd RepoGuard/backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000
```
### Frontend
```bash
cd RepoGuard/frontend
npm install
npm run dev
```
Or run `start.bat` on Windows to launch both servers locally.

## 7. Testing
```bash
cd RepoGuard/backend
.venv\Scripts\python.exe -m pytest tests/test_repoguard.py -v
```

## 8. Limitations & Disclaimer
- The `0–100` Security Score is a **heuristic project indicator**, not a formal security certification.
- A repository with zero detected findings is not guaranteed to be free of vulnerabilities.
- Always revoke and rotate any genuine credentials exposed in code or Git history.
