from collections import defaultdict
from enum import Enum
import html
import re
import secrets
import subprocess
import time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Form, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
import nh3
from database import get_db
from security_logger import log_security_event

router = APIRouter(prefix="/secure", tags=["Hardened (Defense-in-Depth)"])
ph = PasswordHasher()

# In-memory secure session store & sliding-window rate limiter
SECURE_SESSIONS: dict[str, dict] = {}
FAILED_LOGINS: dict[str, list[float]] = defaultdict(list)
MAX_ATTEMPTS = 5
WINDOW_SECONDS = 60


class ExportFormat(str, Enum):
    pdf = "pdf"
    csv = "csv"


# --- T-01 (Priority 3): Hardened Authentication & Session Management ---
@router.post("/auth/login")
def login_secure(
    request: Request,
    response: Response,
    username: str = Form(..., min_length=3, max_length=32),
    password: str = Form(..., min_length=6, max_length=128),
):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()

    # Layer 1: Sliding-window brute-force rate limiting
    FAILED_LOGINS[client_ip] = [
        ts for ts in FAILED_LOGINS[client_ip] if now - ts < WINDOW_SECONDS
    ]
    if len(FAILED_LOGINS[client_ip]) >= MAX_ATTEMPTS:
        log_security_event(
            "T-01", "Brute-Force Login", "/secure/auth/login", client_ip, username, "429 Rate Limited"
        )
        raise HTTPException(status_code=429, detail="Too many failed login attempts. Try again later.")

    # Layer 2: Parameterized lookup + Argon2id constant-time password verification
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    if not user:
        FAILED_LOGINS[client_ip].append(now)
        log_security_event(
            "T-01", "Invalid Login", "/secure/auth/login", client_ip, username, "401 Rejected"
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")

    try:
        ph.verify(user["argon2_hash"], password)
    except VerifyMismatchError:
        FAILED_LOGINS[client_ip].append(now)
        log_security_event(
            "T-01", "Invalid Password", "/secure/auth/login", client_ip, username, "401 Rejected"
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Layer 3: Cryptographically random 256-bit token + HttpOnly/SameSite cookie flags
    FAILED_LOGINS[client_ip].clear()
    token = secrets.token_urlsafe(32)
    SECURE_SESSIONS[token] = {"username": user["username"], "role": user["role"]}
    response.set_cookie(
        key="secure_session_id",
        value=token,
        httponly=True,
        samesite="strict",
        secure=False,  # Set True in production behind HTTPS
        max_age=1800,
    )
    return {"message": f"Securely logged in as {user['username']}", "token_preview": f"{token[:8]}..."}


# --- T-03 (Priority 2): Hardened Catalog Search (SQL Injection Defense) ---
@router.get("/products/search")
def search_products_secure(
    request: Request,
    q: str = Query(default="", max_length=200),
):
    client_ip = request.client.host if request.client else "unknown"

    # Layer 1: Strict allowlist regex validation (blocks SQL metacharacters early)
    if q and not re.fullmatch(r"[A-Za-z0-9\s\-]+", q):
        log_security_event(
            "T-03", "SQL Injection Attempt", "/secure/products/search", client_ip, q, "400 Input Rejected"
        )
        raise HTTPException(status_code=400, detail="Search query contains invalid characters.")

    # Layer 2: Parameterized SQL query (? binding separates code from data)
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, category, price FROM products WHERE name LIKE ?",
        (f"%{q}%",),
    ).fetchall()
    conn.close()
    return {"results": [dict(r) for r in rows]}


# --- T-02 (Priority 4): Hardened Product Reviews (Stored XSS Defense) ---
@router.post("/products/{product_id}/reviews")
def add_review_secure(
    request: Request,
    product_id: int,
    author: str = Form(..., min_length=2, max_length=30),
    comment: str = Form(..., min_length=1, max_length=500),
):
    client_ip = request.client.host if request.client else "unknown"

    # Layer 1: Server-side HTML sanitization using nh3 (strips <script>, onerror, etc.)
    cleaned_comment = nh3.clean(comment, tags=set())
    if cleaned_comment != comment:
        log_security_event(
            "T-02", "Stored XSS Attempt", f"/secure/products/{product_id}/reviews", client_ip, comment, "Sanitized HTML Tags"
        )

    conn = get_db()
    conn.execute(
        "INSERT INTO reviews (product_id, author, comment) VALUES (?, ?, ?)",
        (product_id, html.escape(author), cleaned_comment),
    )
    conn.commit()
    conn.close()
    return {"status": "Review safely stored", "sanitized_comment": cleaned_comment}


@router.get("/products/{product_id}", response_class=HTMLResponse)
def view_product_secure(product_id: int, response: Response):
    conn = get_db()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    reviews = conn.execute(
        "SELECT author, comment FROM reviews WHERE product_id = ?", (product_id,)
    ).fetchall()
    conn.close()

    if not product:
        raise HTTPException(status_code=404, detail="Product not found")

    # Layer 2: Contextual HTML escaping on output
    review_items = "".join(
        f"<li><strong>{html.escape(r['author'])}:</strong> {html.escape(r['comment'])}</li>"
        for r in reviews
    )

    # Layer 3: Strict Content-Security-Policy (CSP) & anti-sniffing headers
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'none'; object-src 'none';"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"

    return f"""
    <html>
      <body>
        <h1>{html.escape(product['name'])} (${product['price']}) [Hardened View]</h1>
        <h3>Customer Reviews</h3>
        <ul>{review_items}</ul>
      </body>
    </html>
    """


# --- T-04 (Priority 1): Hardened Invoice Export (Command Injection Defense) ---
@router.post("/orders/{order_id}/export")
def export_invoice_secure(
    request: Request,
    order_id: int,
    export_format: str = Form("pdf"),
):
    client_ip = request.client.host if request.client else "unknown"

    # Layer 1: Strict Enum allowlist validation before touching subprocess
    try:
        validated_format = ExportFormat(export_format.lower())
    except ValueError:
        log_security_event(
            "T-04", "Command Injection Attempt", f"/secure/orders/{order_id}/export", client_ip, export_format, "400 Enum Rejected"
        )
        raise HTTPException(status_code=400, detail="Invalid export format. Allowed: pdf, csv.")

    # Layer 2: Parameterized argument vector with shell=False (no shell metacharacter parsing)
    cmd_args = [
        "python",
        "-c",
        f"print('Safely exported order #{order_id} as {validated_format.value}')",
    ]
    output = subprocess.check_output(cmd_args, shell=False, text=True)
    return {"status": "exported", "format": validated_format.value, "os_output": output.strip()}