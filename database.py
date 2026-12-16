import hashlib
import sqlite3
from argon2 import PasswordHasher

db_path = "shop.db"
ph = PasswordHasher()

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db() -> None:
    conn = get_db()
    c = conn.cursor()

    c.executescript("""
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            argon2_hash TEXT NOT NULL,
            role TEXT NOT NULL
        );

        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL
        );

        CREATE TABLE reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            author TEXT NOT NULL,
            comment TEXT NOT NULL
        );
        """)
    users = [
        ("admin", "admin@shop.local", hashlib.md5(b"Admin!").hexdigest(), ph.hash("Admin!"),"admin"),
        ("alice", "alice@example.com", hashlib.md5(b"password123").hexdigest(),ph.hash("password123"), "customer"),
    ]
    c.executemany("INSERT INTO users (username, email, password_hash,argon2_hash, role) VALUES (?, ?, ?, ?, ?)",
        users,
        )
    products = [
        ("Mechanical Keyboard", "Electronics", 130.00),
        ("Wireless Mouse", "Electronics", 59.99),
        ("USB-C Wire", "Accessories", 89.99),
    ]
    c.executemany("INSERT INTO products (name, category, price) VALUES (?, ?, ?)",
        products,
    )
    c.execute("INSERT INTO reviews (product_id, author, comment) VALUES (?, ?, ?)",
        (1, "alice", "Great Product!!!!"))
    conn.commit()
    conn.close()
    