@echo off
echo Starting RepoGuard Backend and Frontend...
start "RepoGuard Backend" cmd /k "cd /d %~dp0backend && .venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000"
start "RepoGuard Frontend" cmd /k "cd /d %~dp0frontend && npm run dev"
echo RepoGuard started at http://127.0.0.1:5173 (API: http://127.0.0.1:8000/docs)
