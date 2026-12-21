"""
ShopLite - a deliberately vulnerable demo service.

This is the *target* that the DevSecOps pipeline scans, triages, tests,
signs and gates. It contains intentional flaws so every pipeline stage has
something real to find. Do NOT deploy it anywhere public.

Intentional issues (for the demo):
  * SQL injection in /products/search            (fixed version: /products/search-safe)
  * Reflected XSS in /greet
  * Path traversal in /download
  * Hard-coded secret key, MD5 hashing, debug mode
"""
import hashlib
import os
import sqlite3

from flask import Flask, abort, jsonify, request, send_file
from markupsafe import escape

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FILES_DIR = os.path.join(BASE_DIR, "files")
DB_PATH = os.environ.get("SHOPLITE_DB", ":memory:")

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-123"  # intentional: hard-coded secret


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL, hidden INTEGER)"
    )
    if conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        conn.executemany(
            "INSERT INTO products (name, price, hidden) VALUES (?, ?, ?)",
            [
                ("Laptop", 899.0, 0),
                ("Headphones", 59.0, 0),
                ("Keyboard", 39.0, 0),
                ("INTERNAL-admin-voucher", 0.0, 1),
            ],
        )
        conn.commit()
    return conn


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/products/search")
def search_products():
    q = request.args.get("q", "")
    conn = get_db()
    # intentional: string-built SQL -> SQL injection
    query = "SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE '%" + q + "%'"
    try:
        rows = conn.execute(query).fetchall()
    except sqlite3.Error as exc:
        return jsonify(error=str(exc)), 500
    return jsonify([dict(r) for r in rows])


@app.route("/products/search-safe")
def search_products_safe():
    q = request.args.get("q", "")
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE ?", (f"%{q}%",)
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    # intentional: unescaped user input -> reflected XSS
    return f"<html><body><h1>Hello {name}!</h1></body></html>"


@app.route("/greet-safe")
def greet_safe():
    name = request.args.get("name", "guest")
    return f"<html><body><h1>Hello {escape(name)}!</h1></body></html>"


@app.route("/download")
def download():
    filename = request.args.get("file", "readme.txt")
    # intentional: no path normalisation -> path traversal
    path = os.path.join(FILES_DIR, filename)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path)


@app.route("/token")
def token():
    user = request.args.get("user", "guest")
    # intentional: weak hash used for a security token
    return jsonify(token=hashlib.md5(user.encode()).hexdigest())


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)  # intentional: debug mode
