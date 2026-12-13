"""Sistem Restoran - Secure Containerized Application.

Fitur : login, dashboard, CRUD menu, CRUD pesanan.
Role  : admin (CRUD penuh) dan user (read-only).
Secret: semua dibaca dari environment variable, tidak ada yang ditulis di source code.
"""
import logging
import os
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# ----------------------------------------------------------------------------
# Konfigurasi (dari environment variable)
# ----------------------------------------------------------------------------
def require_env(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} belum diset. "
                           "Lihat .env.example")
    return value

app = Flask(__name__)
app.config.update(
    SECRET_KEY=require_env("SECRET_KEY"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
DB_PATH = os.environ.get("DB_PATH", "restaurant.db")

# Monitoring / logging (Zero Trust: semua kejadian penting tercatat)
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("resto")

ORDER_STATUS = ["Baru", "Diproses", "Selesai", "Dibatalkan"]
CATEGORIES = ["Makanan", "Minuman", "Dessert"]

# ----------------------------------------------------------------------------
# Database (SQLite)
# ----------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin','user'))
        );
        CREATE TABLE IF NOT EXISTS menu (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price INTEGER NOT NULL CHECK (price >= 0),
            stock INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0)
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer TEXT NOT NULL,
            table_no INTEGER NOT NULL,
            menu_id INTEGER NOT NULL REFERENCES menu(id),
            qty INTEGER NOT NULL CHECK (qty > 0),
            status TEXT NOT NULL DEFAULT 'Baru',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    """)
    # Seed akun dari environment variable (password disimpan sebagai hash)
    seeds = [("admin", "ADMIN_PASSWORD", "admin"),
             ("user", "USER_PASSWORD", "user")]
    for username, env_name, role in seeds:
        exists = db.execute("SELECT 1 FROM users WHERE username=?",
                            (username,)).fetchone()
        if not exists:
            db.execute("INSERT INTO users (username,password_hash,role) "
                       "VALUES (?,?,?)",
                       (username, generate_password_hash(require_env(env_name)), role))
    # Seed contoh menu
    if db.execute("SELECT COUNT(*) FROM menu").fetchone()[0] == 0:
        db.executemany("INSERT INTO menu (name,category,price,stock) VALUES (?,?,?,?)", [
            ("Nasi Goreng Spesial", "Makanan", 28000, 40),
            ("Ayam Bakar Madu", "Makanan", 35000, 25),
            ("Soto Ayam", "Makanan", 24000, 30),
            ("Es Teh Manis", "Minuman", 6000, 100),
            ("Jus Alpukat", "Minuman", 15000, 40),
            ("Pisang Goreng Keju", "Dessert", 14000, 20),
        ])
    db.commit()
    db.close()

# ----------------------------------------------------------------------------
# Authentication, Authorization (RBAC) & CSRF
# ----------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper

def admin_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            log.warning("ACCESS DENIED user=%s role=%s path=%s ip=%s",
                        session.get("username"), session.get("role"),
                        request.path, request.remote_addr)
            abort(403)
        return view(*a, **kw)
    return wrapper

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]

app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("_csrf", "")):
            log.warning("CSRF FAIL path=%s ip=%s", request.path, request.remote_addr)
            abort(400)

@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, title="ACCESS DENIED",
                           msg="Role kamu tidak punya izin untuk membuka halaman ini."), 403

@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, title="Halaman tidak ditemukan",
                           msg="Alamat yang kamu buka tidak ada."), 404

@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", code=400, title="Permintaan tidak valid",
                           msg="Sesi form kedaluwarsa atau data tidak valid. Coba ulangi."), 400

# ----------------------------------------------------------------------------
# Routes: auth
# ----------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = get_db().execute("SELECT * FROM users WHERE username=?",
                               (username,)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            session.clear()  # cegah session fixation
            session.update(user_id=row["id"], username=row["username"],
                           role=row["role"])
            log.info("LOGIN OK user=%s role=%s ip=%s", username, row["role"],
                     request.remote_addr)
            return redirect(url_for("dashboard"))
        log.warning("LOGIN FAILED user=%s ip=%s", username, request.remote_addr)
        flash("Username atau password salah.", "error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log.info("LOGOUT user=%s", session.get("username"))
    session.clear()
    return redirect(url_for("login"))

# ----------------------------------------------------------------------------
# Routes: dashboard
# ----------------------------------------------------------------------------
@app.route("/")
@login_required
def dashboard():
    db = get_db()
    stats = {
        "menu": db.execute("SELECT COUNT(*) FROM menu").fetchone()[0],
        "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "active": db.execute("SELECT COUNT(*) FROM orders WHERE status IN ('Baru','Diproses')").fetchone()[0],
        "revenue": db.execute("""SELECT COALESCE(SUM(o.qty*m.price),0) FROM orders o
                                 JOIN menu m ON m.id=o.menu_id
                                 WHERE o.status='Selesai'""").fetchone()[0],
    }
    recent = db.execute("""SELECT o.*, m.name AS menu_name, o.qty*m.price AS total
                           FROM orders o JOIN menu m ON m.id=o.menu_id
                           ORDER BY o.id DESC LIMIT 5""").fetchall()
    return render_template("dashboard.html", stats=stats, recent=recent)

# ----------------------------------------------------------------------------
# Routes: menu  (READ = semua user, CUD = admin)
# ----------------------------------------------------------------------------
def parse_menu_form():
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "")
    try:
        price = int(request.form.get("price", ""))
        stock = int(request.form.get("stock", ""))
    except ValueError:
        return None
    if not name or len(name) > 80 or category not in CATEGORIES or price < 0 or stock < 0:
        return None
    return name, category, price, stock

@app.route("/menu")
@login_required
def menu_list():
    rows = get_db().execute("SELECT * FROM menu ORDER BY category, name").fetchall()
    return render_template("menu.html", items=rows)

@app.route("/menu/new", methods=["GET", "POST"])
@admin_required
def menu_new():
    if request.method == "POST":
        data = parse_menu_form()
        if not data:
            flash("Data menu tidak valid.", "error")
        else:
            db = get_db()
            db.execute("INSERT INTO menu (name,category,price,stock) VALUES (?,?,?,?)", data)
            db.commit()
            log.info("MENU CREATE by=%s name=%s", session["username"], data[0])
            flash("Menu ditambahkan.", "ok")
            return redirect(url_for("menu_list"))
    return render_template("menu_form.html", item=None, categories=CATEGORIES)

@app.route("/menu/<int:item_id>/edit", methods=["GET", "POST"])
@admin_required
def menu_edit(item_id):
    db = get_db()
    item = db.execute("SELECT * FROM menu WHERE id=?", (item_id,)).fetchone()
    if not item:
        abort(404)
    if request.method == "POST":
        data = parse_menu_form()
        if not data:
            flash("Data menu tidak valid.", "error")
        else:
            db.execute("UPDATE menu SET name=?,category=?,price=?,stock=? WHERE id=?",
                       (*data, item_id))
            db.commit()
            log.info("MENU UPDATE by=%s id=%s", session["username"], item_id)
            flash("Menu diperbarui.", "ok")
            return redirect(url_for("menu_list"))
    return render_template("menu_form.html", item=item, categories=CATEGORIES)

@app.route("/menu/<int:item_id>/delete", methods=["POST"])
@admin_required
def menu_delete(item_id):
    db = get_db()
    used = db.execute("SELECT 1 FROM orders WHERE menu_id=? LIMIT 1", (item_id,)).fetchone()
    if used:
        flash("Menu tidak bisa dihapus karena sudah dipakai di pesanan.", "error")
    else:
        db.execute("DELETE FROM menu WHERE id=?", (item_id,))
        db.commit()
        log.info("MENU DELETE by=%s id=%s", session["username"], item_id)
        flash("Menu dihapus.", "ok")
    return redirect(url_for("menu_list"))

# ----------------------------------------------------------------------------
# Routes: pesanan (READ = semua user, CUD = admin)
# ----------------------------------------------------------------------------
@app.route("/orders")
@login_required
def order_list():
    rows = get_db().execute("""SELECT o.*, m.name AS menu_name, o.qty*m.price AS total
                               FROM orders o JOIN menu m ON m.id=o.menu_id
                               ORDER BY o.id DESC""").fetchall()
    return render_template("orders.html", orders=rows)

def parse_order_form():
    customer = request.form.get("customer", "").strip()
    status = request.form.get("status", "Baru")
    try:
        table_no = int(request.form.get("table_no", ""))
        menu_id = int(request.form.get("menu_id", ""))
        qty = int(request.form.get("qty", ""))
    except ValueError:
        return None
    if (not customer or len(customer) > 60 or table_no < 1 or qty < 1
            or qty > 100 or status not in ORDER_STATUS):
        return None
    return customer, table_no, menu_id, qty, status

@app.route("/orders/new", methods=["GET", "POST"])
@admin_required
def order_new():
    db = get_db()
    menu = db.execute("SELECT * FROM menu ORDER BY name").fetchall()
    if request.method == "POST":
        data = parse_order_form()
        if not data or not db.execute("SELECT 1 FROM menu WHERE id=?", (data[2],)).fetchone():
            flash("Data pesanan tidak valid.", "error")
        else:
            db.execute("INSERT INTO orders (customer,table_no,menu_id,qty,status) VALUES (?,?,?,?,?)", data)
            db.commit()
            log.info("ORDER CREATE by=%s customer=%s", session["username"], data[0])
            flash("Pesanan dibuat.", "ok")
            return redirect(url_for("order_list"))
    return render_template("order_form.html", order=None, menu=menu, statuses=ORDER_STATUS)

@app.route("/orders/<int:order_id>/edit", methods=["GET", "POST"])
@admin_required
def order_edit(order_id):
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    if not order:
        abort(404)
    menu = db.execute("SELECT * FROM menu ORDER BY name").fetchall()
    if request.method == "POST":
        data = parse_order_form()
        if not data or not db.execute("SELECT 1 FROM menu WHERE id=?", (data[2],)).fetchone():
            flash("Data pesanan tidak valid.", "error")
        else:
            db.execute("UPDATE orders SET customer=?,table_no=?,menu_id=?,qty=?,status=? WHERE id=?",
                       (*data, order_id))
            db.commit()
            log.info("ORDER UPDATE by=%s id=%s", session["username"], order_id)
            flash("Pesanan diperbarui.", "ok")
            return redirect(url_for("order_list"))
    return render_template("order_form.html", order=order, menu=menu, statuses=ORDER_STATUS)

@app.route("/orders/<int:order_id>/delete", methods=["POST"])
@admin_required
def order_delete(order_id):
    db = get_db()
    db.execute("DELETE FROM orders WHERE id=?", (order_id,))
    db.commit()
    log.info("ORDER DELETE by=%s id=%s", session["username"], order_id)
    flash("Pesanan dihapus.", "ok")
    return redirect(url_for("order_list"))

# Admin-only page: dipakai untuk Test 3 (USER -> /admin -> ACCESS DENIED)
@app.route("/admin")
@admin_required
def admin_panel():
    users = get_db().execute("SELECT id,username,role FROM users").fetchall()
    return render_template("admin.html", users=users)

init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
