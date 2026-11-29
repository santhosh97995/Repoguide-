# SECURITY TESTING DEMONSTRATION FIXTURE ONLY — DO NOT EXECUTE
import hashlib
import os
import pickle
import requests
import sqlite3
import subprocess


def run_unsafe_demo(user_expr: str, cmd: str, payload: bytes, email: str):
    eval(user_expr)
    subprocess.run(cmd, shell=True)
    pickle.loads(payload)
    digest = hashlib.md5(email.encode()).hexdigest()
    requests.get("https://example.com", verify=False)
    conn = sqlite3.connect(":memory:")
    conn.execute(f"SELECT * FROM users WHERE email = '{email}'")
    return digest
