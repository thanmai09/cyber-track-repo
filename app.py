import csv
import hashlib
import hmac
import ipaddress
import io
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from functools import wraps

from flask import (Flask, Response, abort, g, jsonify, redirect,
                   render_template, request, send_file,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# PyInstaller bundle detection
if getattr(sys, 'frozen', False):
    BUNDLE_DIR = sys._MEIPASS          # read-only: templates live here
    BASE = os.path.dirname(sys.executable)  # writable: data/invoices/backup here
else:
    BUNDLE_DIR = os.path.dirname(os.path.abspath(__file__))
    BASE = BUNDLE_DIR

DATA_DIR = os.path.join(BASE, "data")
DB_PATH = os.path.join(DATA_DIR, "shop.db")
INVOICE_DIR = os.path.join(BASE, "invoices")
BACKUP_DIR = os.path.join(BASE, "backup")

MAX_CART_QTY = 100
RESET_TOKEN_TTL_SECONDS = 900
INVOICE_NAME_RE = re.compile(r"^INV-(\d+)\.txt$")


def _load_secret_key():
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    env_mode = (os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "development").lower()
    if env_mode == "production":
        raise RuntimeError("SECRET_KEY environment variable must be set in production")
    return secrets.token_hex(32)


app = Flask(__name__, template_folder=os.path.join(BUNDLE_DIR, 'templates'))
app.secret_key = _load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


# ---------------------------------------------------------------- database

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(text):
    return generate_password_hash(text)


def verify_and_upgrade_password(db, user, password):
    stored = user["password"] or ""
    if stored.startswith(("pbkdf2:", "scrypt:")) or "$" in stored:
        return check_password_hash(stored, password)
    # Transparent upgrade for legacy unsalted MD5 hashes in existing dev fixtures
    if len(stored) == 32 and all(c in "0123456789abcdef" for c in stored.lower()):
        legacy_digest = hashlib.md5(password.encode(), usedforsecurity=False).hexdigest()
        if hmac.compare_digest(stored.lower(), legacy_digest):
            db.execute(
                "UPDATE users SET password=? WHERE id=?",
                (hash_password(password), user["id"]),
            )
            db.commit()
            return True
    return False


SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    name TEXT,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer',
    address TEXT,
    phone TEXT,
    store_credit REAL NOT NULL DEFAULT 0,
    session_version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    price REAL NOT NULL,
    category TEXT,
    description TEXT
);
CREATE TABLE reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    total REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'paid'
);
CREATE TABLE order_items (
    order_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    qty INTEGER NOT NULL
);
CREATE TABLE cart (
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    qty INTEGER NOT NULL
);
CREATE TABLE emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE TABLE password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
"""

USERS = [
    ("admin", "admin@redplanet.example", "Shop Admin", "admin123", "admin",
     "1 Olympus Way, Mars City", "555-0100"),
    ("alice", "alice@example.com", "Alice Chen", "alice-pass-1", "customer",
     "12 Crater Road, Hellas", "555-0111"),
    ("bob", "bob@example.com", "Bob Martin", "bob-pass-1", "customer",
     "48 Dust Lane, Arcadia", "555-0122"),
]

PRODUCTS = [
    ("Olympus Mons Poster", 19.90, "Posters",
     "A <b>large</b> print of the tallest volcano in the solar system."),
    ("Rover Plush Toy", 24.50, "Toys",
     "A soft rover with <i>movable</i> wheels."),
    ("Red Dust Candle", 29.00, "Home",
     "Smells like a quiet evening on another planet."),
    ("Starship Model Kit", 89.00, "Toys",
     "Snap-together model, 240 pieces. <b>Glue not needed.</b>"),
    ("Mission Patch Set", 12.00, "Apparel",
     "Five embroidered patches for your jacket or bag."),
    ("Mars Rock Paperweight", 34.50, "Home",
     "A novelty paperweight, cast from resin. Not a real rock."),
    ("Astronaut Mug", 16.00, "Home",
     "Holds 350 ml of coffee or whatever keeps you going."),
    ("Orbit Hoodie", 64.00, "Apparel",
     "Warm, soft and slightly too large, as hoodies should be."),
]


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(INVOICE_DIR, exist_ok=True)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    for username, email, name, password, role, address, phone in USERS:
        db.execute(
            "INSERT INTO users (username, email, name, password, role, address, phone)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (username, email, name, hash_password(password), role, address, phone))
    db.executemany(
        "INSERT INTO products (name, price, category, description) VALUES (?, ?, ?, ?)",
        PRODUCTS)
    db.executemany(
        "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)",
        [(1, "bob", "Looks great on my wall."),
         (4, "alice", "Took an evening to build. Worth it."),
         (7, "bob", "Keeps coffee warm for a good while.")])
    # seed orders (ids start at 1001)
    db.execute("INSERT INTO orders (id, user_id, total, status) VALUES (1001, 2, 43.90, 'paid')")
    db.execute("INSERT INTO orders (id, user_id, total, status) VALUES (1002, 3, 89.00, 'paid')")
    db.execute("INSERT INTO orders (id, user_id, total, status) VALUES (1003, 1, 12.00, 'paid')")
    db.executemany("INSERT INTO order_items (order_id, product_id, qty) VALUES (?, ?, ?)",
                   [(1001, 1, 1), (1001, 2, 1), (1002, 4, 1), (1003, 5, 1)])
    db.commit()
    # invoices
    for oid, in db.execute("SELECT id FROM orders").fetchall():
        order = db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
        user = db.execute("SELECT * FROM users WHERE id=?", (order[1],)).fetchone()
        lines = db.execute(
            "SELECT p.name, i.qty, p.price FROM order_items i"
            " JOIN products p ON p.id=i.product_id WHERE i.order_id=?", (oid,)).fetchall()
        with open(os.path.join(INVOICE_DIR, "INV-%d.txt" % oid), "w") as f:
            f.write("Red Planet Shop - Invoice %d\n" % oid)
            f.write("Customer: %s\n\n" % user[3])
            for name, qty, price in lines:
                f.write("%-28s x%d  %8.2f\n" % (name, qty, price))
            f.write("\nTotal: %.2f\n" % order[2])
    # nightly backup of the users table
    users_only = sqlite3.connect(":memory:")
    users_only.executescript(SCHEMA.split("CREATE TABLE products")[0])
    users_only.executemany(
        "INSERT INTO users (id, username, email, name, password, role, address, phone, store_credit)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        db.execute("SELECT id, username, email, name, password, role, address, phone,"
                   " store_credit FROM users").fetchall())
    with open(os.path.join(BACKUP_DIR, "shop_backup.sql"), "w") as f:
        for line in users_only.iterdump():
            f.write(line + "\n")
    users_only.close()
    db.close()


init_db()


# ------------------------------------------------------------------ helpers

def current_user():
    uid = session.get("uid")
    sv = session.get("sv")
    if not uid or sv is None:
        return None
    user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if user is None or user["session_version"] != sv:
        session.clear()
        return None
    return user


@app.context_processor
def inject_user():
    user = current_user()
    return {"me": user, "role": user["role"] if user else None}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            return redirect(url_for("login", next=request.path))
        if user["role"] != "admin" or session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def is_safe_redirect_url(target):
    if not target or not isinstance(target, str):
        return False
    if "\\" in target or any(ord(ch) < 32 for ch in target):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urllib.parse.urlsplit(target)
    return (
        not parsed.scheme
        and not parsed.netloc
        and parsed.path.startswith("/")
        and not parsed.path.startswith("//")
    )


def _is_disallowed_ip(ip_obj):
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return _is_disallowed_ip(mapped)
    return False


def validate_external_url(raw_url):
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("URL is required")
    cleaned = raw_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are allowed")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials are not allowed in URLs")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Invalid hostname")
    lower_host = hostname.lower().rstrip(".")
    if lower_host == "localhost" or lower_host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Internal hostnames are not allowed")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Could not resolve hostname") from exc
    if not addr_info:
        raise ValueError("Could not resolve hostname")
    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_disallowed_ip(ip_obj):
            raise ValueError("Access to private or local network addresses is forbidden")
    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            newurl, code, "Redirects are disabled", headers, fp
        )


# --------------------------------------------------------------------- shop

SORT_QUERIES = {
    "name": "SELECT id, name, price, category FROM products ORDER BY name ASC",
    "price": "SELECT id, name, price, category FROM products ORDER BY price ASC",
    "newest": "SELECT id, name, price, category FROM products ORDER BY id DESC",
    "default": "SELECT id, name, price, category FROM products ORDER BY id ASC",
}


@app.route("/")
def index():
    sql = SORT_QUERIES.get(request.args.get("sort"), SORT_QUERIES["default"])
    rows = get_db().execute(sql).fetchall()
    return render_template("index.html", products=rows)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"
    try:
        rows = get_db().execute(
            "SELECT id, name, price, category FROM products WHERE name LIKE ? ESCAPE '\\'",
            (pattern,),
        ).fetchall()
    except sqlite3.Error:
        return render_template("search.html", q=q, rows=[],
                               error="Search failed. Please try again."), 500
    return render_template("search.html", q=q, rows=rows, error=None)


@app.route("/product/<int:pid>")
def product(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if p is None:
        abort(404)
    reviews = db.execute("SELECT * FROM reviews WHERE product_id=? ORDER BY id",
                         (pid,)).fetchall()
    return render_template("product.html", p=p, reviews=reviews)


@app.route("/product/<int:pid>/review", methods=["POST"])
@login_required
def add_review(pid):
    db = get_db()
    db.execute("INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)",
               (pid, current_user()["username"], request.form.get("body", "")))
    db.commit()
    return redirect(url_for("product", pid=pid))


# --------------------------------------------------------------------- auth

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username=?",
            (request.form.get("username", ""),),
        ).fetchone()
        if user and verify_and_upgrade_password(db, user, request.form.get("password", "")):
            session.clear()
            session["uid"] = user["id"]
            session["role"] = user["role"]
            session["sv"] = user["session_version"]
            next_url = request.args.get("next", "")
            if not is_safe_redirect_url(next_url):
                next_url = url_for("index")
            return redirect(next_url)
        error = "Wrong username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/register")
def register():
    return render_template("register.html")


@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(force=True, silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Invalid JSON payload"), 400
    username = data.get("username")
    email = data.get("email")
    password = data.get("password")
    name = data.get("name")
    address = data.get("address")
    phone = data.get("phone")
    for field_name, val in (("username", username), ("email", email), ("password", password)):
        if not isinstance(val, str) or not val.strip():
            return jsonify(error="%s is required" % field_name), 400
    for opt_name, opt_val in (("name", name), ("address", address), ("phone", phone)):
        if opt_val is not None and not isinstance(opt_val, str):
            return jsonify(error="%s must be a string" % opt_name), 400
    username = username.strip()
    email = email.strip()
    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, email, name, password, role, address, phone)"
            " VALUES (?, ?, ?, ?, 'customer', ?, ?)",
            (username, email, name, hash_password(password), address, phone),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That username or email is already used"), 409
    return jsonify(status="created", username=username), 201


@app.route("/reset", methods=["GET", "POST"])
def reset():
    sent = False
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user:
            raw_token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
            expires_at = int(time.time()) + RESET_TOKEN_TTL_SECONDS
            db.execute(
                "UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0",
                (user["id"],),
            )
            db.execute(
                "INSERT INTO password_resets (user_id, token_hash, expires_at, used)"
                " VALUES (?, ?, ?, 0)",
                (user["id"], token_hash, expires_at),
            )
            link = url_for("reset_confirm", token=raw_token)
            db.execute("INSERT INTO emails (user_id, subject, body) VALUES (?, ?, ?)",
                       (user["id"], "Reset your password",
                        "Use this link to choose a new password: " + link))
            db.commit()
        sent = True
    return render_template("reset.html", sent=sent)


@app.route("/reset/confirm", methods=["GET", "POST"])
def reset_confirm():
    token = request.values.get("token", "")
    if not token:
        abort(400)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = int(time.time())
    db = get_db()
    reset_row = db.execute(
        "SELECT * FROM password_resets WHERE token_hash=? AND used=0 AND expires_at>?",
        (token_hash, now),
    ).fetchone()
    if reset_row is None:
        abort(400)
    if request.method == "POST":
        new_password = request.form.get("password", "")
        if not new_password:
            abort(400)
        if not db.in_transaction:
            db.execute("BEGIN IMMEDIATE")
        cur = db.execute(
            "UPDATE password_resets SET used=1 WHERE id=? AND used=0 AND expires_at>?",
            (reset_row["id"], now),
        )
        if cur.rowcount != 1:
            db.rollback()
            abort(400)
        db.execute(
            "UPDATE users SET password=?, session_version=session_version+1 WHERE id=?",
            (hash_password(new_password), reset_row["user_id"]),
        )
        db.commit()
        session.clear()
        return redirect(url_for("login"))
    return render_template("reset_confirm.html", token=token)


@app.route("/mailbox")
@login_required
def mailbox():
    rows = get_db().execute("SELECT * FROM emails WHERE user_id=? ORDER BY id DESC",
                            (session["uid"],)).fetchall()
    return render_template("mailbox.html", emails=rows)


# ------------------------------------------------------------ cart / orders

@app.route("/cart")
@login_required
def cart():
    rows = get_db().execute(
        "SELECT p.id, p.name, p.price, c.qty FROM cart c"
        " JOIN products p ON p.id=c.product_id WHERE c.user_id=?",
        (session["uid"],)).fetchall()
    total = sum(r["price"] * r["qty"] for r in rows)
    return render_template("cart.html", items=rows, total=total)


@app.route("/cart/add", methods=["POST"])
@login_required
def cart_add():
    try:
        pid = int(request.form["product_id"])
        qty = int(request.form.get("qty", "1"))
    except (KeyError, TypeError, ValueError):
        abort(400)
    if pid < 1 or qty < 1 or qty > MAX_CART_QTY:
        abort(400)
    db = get_db()
    prod = db.execute("SELECT id FROM products WHERE id=?", (pid,)).fetchone()
    if prod is None:
        abort(404)
    db.execute("INSERT INTO cart (user_id, product_id, qty) VALUES (?, ?, ?)",
               (session["uid"], pid, qty))
    db.commit()
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["POST"])
@login_required
def checkout():
    db = get_db()
    uid = session["uid"]
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    items = db.execute(
        "SELECT p.id, p.price, c.qty FROM cart c"
        " JOIN products p ON p.id=c.product_id WHERE c.user_id=?", (uid,)).fetchall()
    if not items:
        db.rollback()
        return redirect(url_for("cart"))
    for item in items:
        if item["qty"] < 1 or item["qty"] > MAX_CART_QTY or item["price"] < 0:
            db.rollback()
            abort(400)
    total = round(sum(i["price"] * i["qty"] for i in items), 2)
    if total < 0:
        db.rollback()
        abort(400)
    user_row = db.execute("SELECT store_credit FROM users WHERE id=?", (uid,)).fetchone()
    if user_row is None:
        db.rollback()
        abort(403)
    credit = round(user_row[0], 2)
    if total > 0 and credit > 0:
        used = round(min(credit, total), 2)
        total = round(total - used, 2)
        credit = round(credit - used, 2)
    cur = db.execute("INSERT INTO orders (user_id, total, status) VALUES (?, ?, 'paid')",
                     (uid, total))
    oid = cur.lastrowid
    db.executemany("INSERT INTO order_items (order_id, product_id, qty) VALUES (?, ?, ?)",
                   [(oid, i["id"], i["qty"]) for i in items])
    db.execute("UPDATE users SET store_credit=? WHERE id=?", (credit, uid))
    db.execute("DELETE FROM cart WHERE user_id=?", (uid,))
    db.commit()
    with open(os.path.join(INVOICE_DIR, "INV-%d.txt" % oid), "w") as f:
        f.write("Red Planet Shop - Invoice %d\nTotal: %.2f\n" % (oid, total))
    return redirect(url_for("order", oid=oid))


@app.route("/orders")
@login_required
def orders():
    rows = get_db().execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC",
                            (session["uid"],)).fetchall()
    return render_template("orders.html", orders=rows)


@app.route("/orders/<int:oid>")
@login_required
def order(oid):
    db = get_db()
    o = db.execute("SELECT o.*, u.name AS customer, u.address FROM orders o"
                   " JOIN users u ON u.id=o.user_id WHERE o.id=?", (oid,)).fetchone()
    if o is None:
        abort(404)
    if o["user_id"] != session["uid"] and session.get("role") != "admin":
        abort(403)
    lines = db.execute(
        "SELECT p.name, p.price, i.qty FROM order_items i"
        " JOIN products p ON p.id=i.product_id WHERE i.order_id=?", (oid,)).fetchall()
    return render_template("order.html", o=o, lines=lines)


@app.route("/orders/<int:oid>/refund", methods=["POST"])
@login_required
def refund(oid):
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if o is None:
        abort(404)
    if o["user_id"] != session["uid"]:
        abort(403)
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    cur = db.execute(
        "UPDATE orders SET status='refunded' WHERE id=? AND user_id=? AND status='paid'",
        (oid, session["uid"]),
    )
    if cur.rowcount != 1:
        db.rollback()
        abort(409)
    db.execute(
        "UPDATE users SET store_credit = ROUND(store_credit + ?, 2) WHERE id=?",
        (o["total"], session["uid"]),
    )
    db.commit()
    return redirect(url_for("account"))


@app.route("/invoice")
@login_required
def invoice():
    name = request.args.get("file", "")
    if "\x00" in name:
        abort(404)
    match = INVOICE_NAME_RE.fullmatch(name)
    if not match:
        abort(404)
    oid = int(match.group(1))
    order_row = get_db().execute(
        "SELECT user_id FROM orders WHERE id=?", (oid,)
    ).fetchone()
    if order_row is None:
        abort(404)
    if order_row["user_id"] != session["uid"] and session.get("role") != "admin":
        abort(403)
    base_dir = os.path.realpath(INVOICE_DIR)
    target_path = os.path.realpath(os.path.join(base_dir, name))
    if os.path.commonpath([base_dir, target_path]) != base_dir:
        abort(404)
    if not os.path.isfile(target_path):
        abort(404)
    return send_file(target_path)


# ------------------------------------------------------------------ account

@app.route("/account")
@login_required
def account():
    return render_template("account.html")


@app.route("/api/users/<int:uid>")
@login_required
def api_user(uid):
    if uid != session["uid"] and session.get("role") != "admin":
        abort(403)
    row = get_db().execute(
        "SELECT id, username, email, name, role, address, phone, store_credit"
        " FROM users WHERE id=?",
        (uid,),
    ).fetchone()
    if row is None:
        abort(404)
    return jsonify({
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "name": row["name"],
        "role": row["role"],
        "address": row["address"],
        "phone": row["phone"],
        "store_credit": row["store_credit"],
    })


# -------------------------------------------------------------------- admin

@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "products": db.execute("SELECT COUNT(*) FROM products").fetchone()[0],
    }
    return render_template("admin.html", stats=stats)


@app.route("/admin/export")
@admin_required
def admin_export():
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "username", "email", "name", "role"])
    for u in get_db().execute(
            "SELECT id, username, email, name, role FROM users ORDER BY id"):
        writer.writerow(list(u))
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=users.csv"},
    )


@app.route("/admin/import-image", methods=["GET", "POST"])
@admin_required
def import_image():
    preview = None
    error = None
    if request.method == "POST":
        raw_url = request.form.get("url", "")
        try:
            safe_url = validate_external_url(raw_url)
            opener = urllib.request.build_opener(_NoRedirectHandler())
            req = urllib.request.Request(
                safe_url,
                headers={"User-Agent": "RedPlanetShop-ImageImport/1.0"},
            )
            with opener.open(req, timeout=5) as resp:
                preview = resp.read(2000).decode("utf-8", "replace")
        except Exception as e:
            error = "Could not fetch that address: %s" % e
    return render_template("import_image.html", preview=preview, error=error)


# --------------------------------------------------------------- misc routes

@app.route("/health")
def health():
    out = subprocess.run(["date", "-u"], capture_output=True, text=True)
    return jsonify(status="ok", time=out.stdout.strip())


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /backup/\n", mimetype="text/plain")


@app.route("/backup/<path:name>")
def backup(name):
    return send_from_directory(BACKUP_DIR, name)


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    app.run(host=host, port=port)
