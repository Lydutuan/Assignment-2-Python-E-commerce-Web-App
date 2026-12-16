import json
from pathlib import Path
import sys
import pytest
from fastapi.testclient import TestClient

# Allow importing main, database, and security_logger from the parent folder
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database import init_db
from vuln import app
from security_logger import LOG_FILE

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_environment():
    """Reset the SQLite database and clear security logs before each test."""
    init_db()
    if LOG_FILE.exists():
        LOG_FILE.unlink()
    yield


def read_logged_events() -> list[dict]:
    if not LOG_FILE.exists():
        return []
    return [
        json.loads(line)
        for line in LOG_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ==============================================================================
# T-04 (Priority 1): Shell / Command Injection
# ==============================================================================
def test_t04_command_injection_vulnerable_vs_hardened():
    exploit_payload = "pdf & echo PWNED_OS_SHELL"

    # 1. Vulnerable endpoint executes injected OS command
    vuln_res = client.post("/vuln/orders/101/export", data={"export_format": exploit_payload})
    assert vuln_res.status_code == 200
    assert "PWNED_OS_SHELL" in vuln_res.json()["os_output"]

    # 2. Hardened endpoint rejects non-Enum payload and logs T-04 alert
    sec_res = client.post("/secure/orders/101/export", data={"export_format": exploit_payload})
    assert sec_res.status_code == 400
    assert "Invalid export format" in sec_res.json()["detail"]

    events = read_logged_events()
    assert any(e["threat_id"] == "T-04" and e["action_taken"] == "400 Enum Rejected" for e in events)

    # 3. Legitimate request succeeds safely on hardened endpoint
    valid_res = client.post("/secure/orders/101/export", data={"export_format": "csv"})
    assert valid_res.status_code == 200
    assert valid_res.json()["format"] == "csv"


# ==============================================================================
# T-03 (Priority 2): SQL Injection (SQLi)
# ==============================================================================
def test_t03_sql_injection_vulnerable_vs_hardened():
    sqli_payload = "' UNION SELECT id, username, password_hash, 0 FROM users --"

    # 1. Vulnerable endpoint dumps admin & alice password hashes
    vuln_res = client.get("/vuln/products/search", params={"q": sqli_payload})
    assert vuln_res.status_code == 200
    leaked_names = [row["name"] for row in vuln_res.json()["results"]]
    assert "admin" in leaked_names

    # 2. Hardened endpoint blocks SQL metacharacters and logs T-03 alert
    sec_res = client.get("/secure/products/search", params={"q": sqli_payload})
    assert sec_res.status_code == 400

    events = read_logged_events()
    assert any(e["threat_id"] == "T-03" and e["action_taken"] == "400 Input Rejected" for e in events)

    # 3. Legitimate keyword search returns expected product safely
    valid_res = client.get("/secure/products/search", params={"q": "Keyboard"})
    assert valid_res.status_code == 200
    assert len(valid_res.json()["results"]) == 1
    assert valid_res.json()["results"][0]["name"] == "Mechanical Keyboard"


# ==============================================================================
# T-01 (Priority 3): Broken Authentication & Session Management
# ==============================================================================
def test_t01_broken_auth_vulnerable_vs_hardened():
    # 1. Vulnerable login issues predictable sequential token without HttpOnly
    vuln_res = client.post(
        "/vuln/auth/login", data={"username": "alice", "password": "password123"}
    )
    assert vuln_res.status_code == 200
    assert vuln_res.json()["session_id"].startswith("session_")
    assert "httponly" not in vuln_res.headers.get("set-cookie", "").lower()

    # 2. Hardened login issues high-entropy token with HttpOnly & SameSite=strict
    sec_res = client.post(
        "/secure/auth/login", data={"username": "alice", "password": "password123"}
    )
    assert sec_res.status_code == 200
    cookie_header = sec_res.headers.get("set-cookie", "").lower()
    assert "httponly" in cookie_header
    assert "samesite=strict" in cookie_header

    # 3. Brute-force protection triggers HTTP 429 after 5 failed attempts
    for _ in range(5):
        fail_res = client.post(
            "/secure/auth/login", data={"username": "alice", "password": "wrongpassword"}
        )
        assert fail_res.status_code == 401

    blocked_res = client.post(
        "/secure/auth/login", data={"username": "alice", "password": "password123"}
    )
    assert blocked_res.status_code == 429

    events = read_logged_events()
    assert any(e["threat_id"] == "T-01" and e["action_taken"] == "429 Rate Limited" for e in events)


# ==============================================================================
# T-02 (Priority 4): Stored Cross-Site Scripting (XSS)
# ==============================================================================
def test_t02_stored_xss_vulnerable_vs_hardened():
    xss_payload = "<script>alert('XSS_PWNED')</script>Great product!"

    # 1. Vulnerable review endpoint stores & renders raw <script> tag unescaped
    client.post(
        "/vuln/products/1/reviews", data={"author": "mallory", "comment": xss_payload}
    )
    vuln_page = client.get("/vuln/products/1")
    assert "<script>alert('XSS_PWNED')</script>" in vuln_page.text

    # 2. Hardened review endpoint strips <script>, escapes output, and sets CSP header
    post_sec = client.post(
        "/secure/products/1/reviews", data={"author": "mallory", "comment": xss_payload}
    )
    assert post_sec.status_code == 200
    assert "<script>" not in post_sec.json()["sanitized_comment"]

    sec_page = client.get("/secure/products/1")
    assert "<script>" not in sec_page.text
    assert "script-src 'none'" in sec_page.headers.get("content-security-policy", "")

    events = read_logged_events()
    assert any(e["threat_id"] == "T-02" and e["action_taken"] == "Sanitized HTML Tags" for e in events)