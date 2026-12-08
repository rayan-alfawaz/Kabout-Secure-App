import os
import time
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
import bcrypt
from flask import Flask, render_template, request, redirect, url_for, session, flash

app = Flask(__name__)
app.secret_key = os.environ.get("KABOUT_SECRET_KEY", "kabout-se3801-secret-key")
app.permanent_session_lifetime = timedelta(minutes=5)

DB_NAME = "kabout.db"
SESSION_TIMEOUT = 300  # 5 minutes in seconds (SR-09)


def get_db():
    # WAL mode + timeout ensures availability under concurrent requests (SR-04)
    conn = sqlite3.connect(DB_NAME, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def hash_password(password):
    # One-way bcrypt password hashing (SR-10)
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def check_password(password, password_hash):
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def log_login(user_identifier, result):
    # Record login attempts with identifier, date, time, and result (SR-07)
    now = datetime.now()
    conn = get_db()
    conn.execute(
        "INSERT INTO activity_logs (user_identifier, log_date, log_time, result) VALUES (?, ?, ?, ?)",
        (user_identifier, now.strftime("%Y-%m-%d"), now.strftime("%H:%M:%S"), result),
    )
    conn.commit()
    conn.close()


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS workshops (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            manager_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            is_approved INTEGER NOT NULL DEFAULT 0
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS quotation_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            workshop_id INTEGER NOT NULL,
            service_desc TEXT NOT NULL,
            quoted_price REAL DEFAULT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_identifier TEXT NOT NULL,
            log_date TEXT NOT NULL,
            log_time TEXT NOT NULL,
            result TEXT NOT NULL
        )
    """)

    # Seed initial demo data once
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        users = [
            ("System Admin", "admin@kabout.sa", hash_password("Admin@123"), "admin"),
            ("Ahmed (Car Owner 1)", "ahmed@kabout.sa", hash_password("User@123"), "car_owner"),
            ("Saud (Car Owner 2)", "saud@kabout.sa", hash_password("User@123"), "car_owner"),
            ("Khaled (Al-Nukhba Workshop)", "nukhba@kabout.sa", hash_password("Work@123"), "workshop_manager"),
            ("Fahad (Al-Majd Workshop)", "majd@kabout.sa", hash_password("Work@123"), "workshop_manager"),
        ]
        cur.executemany(
            "INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)",
            users,
        )

        # Workshop 1 is approved; Workshop 2 is pending admin approval (SR-06)
        cur.executemany(
            "INSERT INTO workshops (manager_id, name, is_approved) VALUES (?, ?, ?)",
            [
                (4, "Al-Nukhba Auto Workshop", 1),
                (5, "Al-Majd Bodywork Workshop", 0),
            ],
        )

        # Request #1 belongs to Ahmed (id=2); Request #2 belongs to Saud (id=3) (SR-01)
        cur.executemany(
            "INSERT INTO quotation_requests (owner_id, workshop_id, service_desc, quoted_price) VALUES (?, ?, ?, ?)",
            [
                (2, 1, "AC Refilling & Checkup", 250.0),
                (3, 1, "Front Brake Pads Replacement", None),
            ],
        )

    conn.commit()
    conn.close()


@app.before_request
def check_session_timeout():
    # Automatically log users out after 5 minutes of inactivity (SR-09)
    if "user_id" in session:
        now = time.time()
        if now - session.get("last_activity", now) > SESSION_TIMEOUT:
            session.clear()
            flash("Session expired after 5 minutes of inactivity. Please log in again.")
            return redirect(url_for("login"))
        session["last_activity"] = now


def login_required(f):
    # Require valid login before accessing protected pages (SR-05)
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        # Parameterized query prevents SQL Injection
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()

        if user and check_password(password, user["password_hash"]):
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["full_name"] = user["full_name"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            session["last_activity"] = time.time()

            log_login(email, "Success")
            return redirect(url_for("dashboard"))

        log_login(email or "unknown", "Failed")
        flash("Invalid email or password.")
        return render_template("login.html"), 401

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "car_owner")
        workshop_name = request.form.get("workshop_name", "").strip()

        if role not in ("car_owner", "workshop_manager"):
            role = "car_owner"

        if not full_name or not email or not password:
            flash("All fields are required.")
            return render_template("register.html"), 400

        conn = get_db()
        if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
            conn.close()
            flash("Email already registered.")
            return render_template("register.html"), 400

        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)",
            (full_name, email, hash_password(password), role),
        )
        if role == "workshop_manager":
            cur.execute(
                "INSERT INTO workshops (manager_id, name, is_approved) VALUES (?, ?, 0)",
                (cur.lastrowid, workshop_name or f"{full_name} Workshop"),
            )
        conn.commit()
        conn.close()

        flash("Registration successful. Please log in.")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    role = session["role"]
    user_id = session["user_id"]
    workshops = conn.execute("SELECT * FROM workshops WHERE is_approved = 1").fetchall()

    if role == "car_owner":
        # Car owners see ONLY their own service requests (SR-01)
        reqs = conn.execute(
            """
            SELECT qr.*, w.name AS workshop_name
            FROM quotation_requests qr
            JOIN workshops w ON qr.workshop_id = w.id
            WHERE qr.owner_id = ?
            """,
            (user_id,),
        ).fetchall()
    elif role == "workshop_manager":
        reqs = conn.execute(
            """
            SELECT qr.*, w.name AS workshop_name, u.full_name AS owner_name
            FROM quotation_requests qr
            JOIN workshops w ON qr.workshop_id = w.id
            JOIN users u ON qr.owner_id = u.id
            WHERE w.manager_id = ?
            """,
            (user_id,),
        ).fetchall()
    else:
        reqs = []

    conn.close()
    return render_template("dashboard.html", workshops=workshops, requests=reqs)


@app.route("/profile/<int:user_id>")
@login_required
def profile(user_id):
    # Prevent car owners from viewing another user's profile via URL/ID (SR-01)
    if session["role"] != "admin" and session["user_id"] != user_id:
        return render_template("error.html", message="Access Denied: You can only view your own profile."), 403

    conn = get_db()
    user = conn.execute(
        "SELECT id, full_name, email, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    if not user:
        return render_template("error.html", message="User not found."), 404
    return render_template("profile.html", user=user)


@app.route("/requests/new", methods=["POST"])
@login_required
def create_request():
    if session["role"] != "car_owner":
        return render_template("error.html", message="Access Denied."), 403

    workshop_id = request.form.get("workshop_id", "")
    service_desc = request.form.get("service_desc", "").strip()
    if not workshop_id.isdigit() or not service_desc:
        flash("Please select a workshop and enter service details.")
        return redirect(url_for("dashboard"))

    conn = get_db()
    conn.execute(
        "INSERT INTO quotation_requests (owner_id, workshop_id, service_desc) VALUES (?, ?, ?)",
        (session["user_id"], int(workshop_id), service_desc),
    )
    conn.commit()
    conn.close()
    flash("Quotation request submitted.")
    return redirect(url_for("dashboard"))


@app.route("/request/<int:req_id>")
@login_required
def view_request(req_id):
    conn = get_db()
    req_row = conn.execute(
        """
        SELECT qr.*, w.name AS workshop_name, w.manager_id, u.full_name AS owner_name
        FROM quotation_requests qr
        JOIN workshops w ON qr.workshop_id = w.id
        JOIN users u ON qr.owner_id = u.id
        WHERE qr.id = ?
        """,
        (req_id,),
    ).fetchone()
    conn.close()

    if not req_row:
        return render_template("error.html", message="Request not found."), 404

    # Prevent car owners from accessing another car owner's request via URL/ID (SR-01)
    if session["role"] == "car_owner" and req_row["owner_id"] != session["user_id"]:
        return render_template("error.html", message="Access Denied: You can only view your own requests."), 403

    if session["role"] == "workshop_manager" and req_row["manager_id"] != session["user_id"]:
        return render_template("error.html", message="Access Denied."), 403

    return render_template("request_detail.html", req=req_row)


@app.route("/request/<int:req_id>/price", methods=["POST"])
@login_required
def update_price(req_id):
    # Prevent car owners from modifying quotation prices (SR-02)
    if session["role"] != "workshop_manager":
        return render_template("error.html", message="Access Denied: Only workshop managers can set prices."), 403

    raw_price = request.form.get("quoted_price", "").strip()
    try:
        price = float(raw_price)
    except ValueError:
        price = -1

    # Reject quotations with zero or negative prices (SR-08)
    if price <= 0:
        flash("Invalid price: Quotation price must be greater than zero.")
        return redirect(url_for("view_request", req_id=req_id))

    conn = get_db()
    conn.execute(
        "UPDATE quotation_requests SET quoted_price = ? WHERE id = ?",
        (round(price, 2), req_id),
    )
    conn.commit()
    conn.close()

    flash("Quotation price updated.")
    return redirect(url_for("view_request", req_id=req_id))


@app.route("/admin")
@login_required
def admin_panel():
    # Allow ONLY system administrators to manage workshop approvals & view logs (SR-06, SR-07)
    if session["role"] != "admin":
        return render_template("error.html", message="Access Denied: System Administrator role required."), 403

    conn = get_db()
    workshops = conn.execute(
        """
        SELECT w.*, u.full_name AS manager_name, u.email AS manager_email
        FROM workshops w JOIN users u ON w.manager_id = u.id
        """
    ).fetchall()
    logs = conn.execute("SELECT * FROM activity_logs ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("admin.html", workshops=workshops, logs=logs)


@app.route("/admin/approve/<int:workshop_id>", methods=["POST"])
@login_required
def approve_workshop(workshop_id):
    # Allow ONLY system administrators to approve workshop registrations (SR-06)
    if session["role"] != "admin":
        return render_template("error.html", message="Access Denied: Only administrators can approve workshops."), 403

    conn = get_db()
    conn.execute("UPDATE workshops SET is_approved = 1 WHERE id = ?", (workshop_id,))
    conn.commit()
    conn.close()
    flash("Workshop approved.")
    return redirect(url_for("admin_panel"))


@app.route("/admin/logs/<int:log_id>", methods=["GET", "POST", "PUT", "DELETE"])
@login_required
def block_log_modification(log_id):
    # Prevent all users from editing or deleting activity log entries (SR-03)
    return render_template("error.html", message="Access Denied: Activity logs cannot be edited or deleted."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", message="Page not found."), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return render_template("error.html", message="Operation not allowed."), 405


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", message="An unexpected error occurred."), 500


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
