import base64
import csv
import hashlib
import io
import os
import sqlite3
import subprocess
import urllib.request
from functools import wraps

import sys

from flask import (Flask, Response, abort, g, jsonify, redirect,
                   render_template, request, send_file,
                   send_from_directory, session, url_for)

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

app = Flask(__name__, template_folder=os.path.join(BUNDLE_DIR, 'templates'))
app.secret_key = "redplanet"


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


def md5(text):
    return hashlib.md5(text.encode()).hexdigest()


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
    store_credit REAL NOT NULL DEFAULT 0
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
            (username, email, name, md5(password), role, address, phone))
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
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


@app.context_processor
def inject_user():
    return {"me": current_user(), "role": session.get("role")}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("uid"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


# --------------------------------------------------------------------- shop

SORTS = {"name": "name", "price": "price", "newest": "id DESC"}


@app.route("/")
def index():
    order = SORTS.get(request.args.get("sort"), "id")
    rows = get_db().execute(
        f"SELECT id, name, price, category FROM products ORDER BY {order}").fetchall()
    return render_template("index.html", products=rows)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    sql = ("SELECT id, name, price, category FROM products WHERE name LIKE '%"
           + q + "%'")
    try:
        rows = get_db().execute(sql).fetchall()
    except sqlite3.Error as e:
        return render_template("search.html", q=q, rows=[],
                               error="Search failed: %s" % e), 500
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
        user = get_db().execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (request.form.get("username", ""), md5(request.form.get("password", "")))
        ).fetchone()
        if user:
            session["uid"] = user["id"]
            session["role"] = user["role"]
            return redirect(request.args.get("next") or url_for("index"))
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
    data = request.get_json(force=True, silent=True) or {}
    allowed = ["username", "email", "name", "password", "role", "address", "phone"]
    record = {k: data[k] for k in allowed if k in data}
    for needed in ("username", "email", "password"):
        if not record.get(needed):
            return jsonify(error="%s is required" % needed), 400
    record["password"] = md5(record["password"])
    columns = ", ".join(record.keys())
    marks = ", ".join("?" for _ in record)
    db = get_db()
    try:
        db.execute("INSERT INTO users (%s) VALUES (%s)" % (columns, marks),
                   list(record.values()))
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That username or email is already used"), 409
    return jsonify(status="created", username=record["username"]), 201


@app.route("/reset", methods=["GET", "POST"])
def reset():
    sent = False
    if request.method == "POST":
        email = request.form.get("email", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user:
            token = base64.urlsafe_b64encode(email.encode()).decode()
            link = url_for("reset_confirm", token=token)
            db.execute("INSERT INTO emails (user_id, subject, body) VALUES (?, ?, ?)",
                       (user["id"], "Reset your password",
                        "Use this link to choose a new password: " + link))
            db.commit()
        sent = True
    return render_template("reset.html", sent=sent)


@app.route("/reset/confirm", methods=["GET", "POST"])
def reset_confirm():
    token = request.values.get("token", "")
    try:
        email = base64.urlsafe_b64decode(token.encode()).decode()
    except Exception:
        abort(400)
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if user is None:
        abort(404)
    if request.method == "POST":
        db.execute("UPDATE users SET password=? WHERE id=?",
                   (md5(request.form.get("password", "")), user["id"]))
        db.commit()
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
    pid = int(request.form["product_id"])
    qty = int(request.form.get("qty", "1"))
    db = get_db()
    db.execute("INSERT INTO cart (user_id, product_id, qty) VALUES (?, ?, ?)",
               (session["uid"], pid, qty))
    db.commit()
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["POST"])
@login_required
def checkout():
    db = get_db()
    uid = session["uid"]
    items = db.execute(
        "SELECT p.id, p.price, c.qty FROM cart c"
        " JOIN products p ON p.id=c.product_id WHERE c.user_id=?", (uid,)).fetchall()
    if not items:
        return redirect(url_for("cart"))
    total = sum(i["price"] * i["qty"] for i in items)
    credit = db.execute("SELECT store_credit FROM users WHERE id=?", (uid,)).fetchone()[0]
    if total > 0 and credit > 0:
        used = min(credit, total)
        total -= used
        credit -= used
    elif total < 0:
        credit += -total
        total = 0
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
    lines = db.execute(
        "SELECT p.name, p.price, i.qty FROM order_items i"
        " JOIN products p ON p.id=i.product_id WHERE i.order_id=?", (oid,)).fetchall()
    return render_template("order.html", o=o, lines=lines)


@app.route("/orders/<int:oid>/refund", methods=["POST"])
@login_required
def refund(oid):
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if o is None or o["user_id"] != session["uid"]:
        abort(403)
    db.execute("UPDATE users SET store_credit = store_credit + ? WHERE id=?",
               (o["total"], session["uid"]))
    db.execute("UPDATE orders SET status='refunded' WHERE id=?", (oid,))
    db.commit()
    return redirect(url_for("account"))


@app.route("/invoice")
@login_required
def invoice():
    name = request.args.get("file", "")
    path = os.path.join(INVOICE_DIR, name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path)


# ------------------------------------------------------------------ account

@app.route("/account")
@login_required
def account():
    return render_template("account.html")


@app.route("/api/users/<int:uid>")
@login_required
def api_user(uid):
    row = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


# -------------------------------------------------------------------- admin

@app.route("/admin")
@login_required
def admin():
    if session.get("role") != "admin":
        abort(403)
    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "products": db.execute("SELECT COUNT(*) FROM products").fetchone()[0],
    }
    return render_template("admin.html", stats=stats)


@app.route("/admin/export")
def admin_export():
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "username", "email", "name", "password", "role"])
    for u in get_db().execute(
            "SELECT id, username, email, name, password, role FROM users"):
        writer.writerow(list(u))
    return Response(buf.getvalue(), mimetype="text/csv")


@app.route("/admin/import-image", methods=["GET", "POST"])
@login_required
def import_image():
    if session.get("role") != "admin":
        abort(403)
    preview = None
    error = None
    if request.method == "POST":
        url = request.form.get("url", "")
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                preview = resp.read(2000).decode("utf-8", "replace")
        except Exception as e:
            error = "Could not fetch that address: %s" % e
    return render_template("import_image.html", preview=preview, error=error)


@app.route("/internal/metadata")
def internal_metadata():
    if request.remote_addr != "127.0.0.1":
        abort(403)
    return jsonify(service="inventory-sync", api_key="RP-INT-7c1f9e24b0")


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
    app.run(host="0.0.0.0", port=5000)
