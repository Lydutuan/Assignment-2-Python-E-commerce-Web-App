import hashlib
import subprocess
from fastapi import FastAPI, Form, HTTPException, Response
from fastapi.responses import HTMLResponse
from database import get_db, init_db
from hardened import router as secure_router

app = FastAPI(title="E-Commerce Shop")
app.include_router(secure_router)
# Predictable sequential session counter (T-01: Broken Auth / Session)
ACTIVE_SESSIONS: dict[str, str] = {}
session_counter = 1000


@app.on_event("startup")
def startup_event() -> None:
    init_db()


# --- DF1 / T-01: Broken Authentication & Predictable Session ID ---
@app.post("/vuln/auth/login")
def login_vuln(response: Response, username: str = Form(...), password: str = Form(...)):
    global session_counter
    conn = get_db()
    pw_hash = hashlib.md5(password.encode()).hexdigest()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ? AND password_hash = ?",
        (username, pw_hash),
    ).fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    session_counter += 1
    token = f"session_{session_counter}"
    ACTIVE_SESSIONS[token] = user["username"]
    response.set_cookie(key="session_id", value=token)
    return {"message": f"Logged in as {user['username']}", "session_id": token}

# --- DF3 / T-03: SQL Injection in Product Catalog Search ---
@app.get("/vuln/products/search")
def search_products_vuln(q: str = ""):
    conn = get_db()
    query = f"SELECT id, name, category, price FROM products WHERE name LIKE '%{q}%'"
    try:
        rows = conn.execute(query).fetchall()
    except Exception as exc:
        conn.close()
        raise HTTPException(status_code=400, detail=f"SQL Error: {exc}")
    conn.close()
    return {"query_executed": query, "results": [dict(r) for r in rows]}

# --- DF2 / T-02: Stored Cross-Site Scripting (XSS) in Product Reviews ---
@app.post("/vuln/products/{product_id}/reviews")
def add_review_vuln(product_id: int, author: str = Form(...), comment: str = Form(...)):
    conn = get_db()
    # VULNERABLE: Stores raw HTML/JS with zero sanitization
    conn.execute(
        "INSERT INTO reviews (product_id, author, comment) VALUES (?, ?, ?)",
        (product_id, author, comment),
    )
    conn.commit()
    conn.close()
    return {"status": "Review posted"}


@app.get("/vuln/products/{product_id}", response_class=HTMLResponse)
def view_product_vuln(product_id: int):
    conn = get_db()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    reviews = conn.execute(
        "SELECT author, comment FROM reviews WHERE product_id = ?", (product_id,)
    ).fetchall()
    conn.close()

    if not product:
        raise HTTPException(status_code=404, detail="Product not found")

    # VULNERABLE: Renders raw comment directly into HTML without escaping
    review_items = "".join(
        f"<li><strong>{r['author']}:</strong> {r['comment']}</li>" for r in reviews
    )
    return f"""
    <html>
      <body>
        <h1>{product['name']} (${product['price']})</h1>
        <h3>Customer Reviews</h3>
        <ul>{review_items}</ul>
      </body>
    </html>
    """


# --- DF4 / T-04: Shell / Command Injection in Invoice Export ---
@app.post("/vuln/orders/{order_id}/export")
def export_invoice_vuln(order_id: int, export_format: str = Form("pdf")):
    # VULNERABLE: shell=True executes chained OS commands (; or &)
    cmd = f"echo Exporting order #{order_id} as {export_format}"
    output = subprocess.check_output(cmd, shell=True, text=True)
    return {"command_executed": cmd, "os_output": output}
