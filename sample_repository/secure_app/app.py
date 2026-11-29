# Secure comparison fixture
import ast
import hashlib
import os
import secrets
import sqlite3
import subprocess
import requests

API_KEY = os.getenv("API_KEY")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DEBUG = os.getenv("DEBUG", "false").lower() == "true"


def run_safe_demo(expr: str, email: str):
    ast.literal_eval(expr)
    subprocess.run(["git", "--version"], shell=False, check=True)
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(email.encode()).hexdigest()
    requests.get("https://example.com", timeout=10)
    conn = sqlite3.connect(":memory:")
    conn.execute("SELECT 1 WHERE ? != ''", (email,))
    return token, digest
