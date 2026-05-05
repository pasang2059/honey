import os
import re
import json
import uuid
import sqlite3
import datetime
from functools import wraps

import click
from flask import (
    Flask,
    g,
    request,
    session,
    redirect,
    url_for,
    render_template,
    abort,
    flash,
    send_from_directory,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR)
DATABASE = os.path.join(BASE_DIR, "database.sqlite")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")

# Local VS Code testing writes to ./logs by default.
# On the VM, systemd sets HONEYPOT_LOG_DIR=/var/log/honeypot-project.
LOG_DIR = os.environ.get("HONEYPOT_LOG_DIR", os.path.join(PROJECT_DIR, "logs"))

APP_LOG = os.path.join(LOG_DIR, "app_security.log")
WEB_HONEYPOT_LOG = os.path.join(LOG_DIR, "web_honeypot.log")

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "gif"}
MAX_USERNAME_LENGTH = 30
MAX_DISPLAY_NAME_LENGTH = 80
MAX_BIO_LENGTH = 300

app = Flask(__name__)

# On the VM, override this through systemd.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "CHANGE_THIS_SECRET_KEY_FOR_LOCAL_DEV_ONLY")
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)


# -------------------------
# Database
# -------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_database():
    db = get_db()

    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            enabled INTEGER NOT NULL DEFAULT 1,
            display_name TEXT,
            bio TEXT,
            avatar_filename TEXT,
            created_at TEXT NOT NULL
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            username TEXT,
            source_ip TEXT,
            user_agent TEXT,
            method TEXT,
            path TEXT,
            query_string TEXT,
            status_code INTEGER,
            possible_attack_category TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        )
    """)

    db.commit()


@app.cli.command("init-db")
def init_db_command():
    init_database()
    click.echo("Database initialized.")


@app.cli.command("create-admin")
@click.argument("username")
@click.argument("password")
def create_admin_command(username, password):
    init_database()

    if not valid_username(username):
        click.echo("Invalid username. Use 3-30 letters, numbers, or underscore.")
        return

    if len(password) < 8:
        click.echo("Password must be at least 8 characters.")
        return

    db = get_db()
    password_hash = generate_password_hash(password)

    try:
        db.execute(
            """
            INSERT INTO users (username, password_hash, role, enabled, created_at)
            VALUES (?, ?, 'admin', 1, ?)
            """,
            (username, password_hash, utc_now())
        )
        db.commit()
        click.echo("Admin created.")
    except sqlite3.IntegrityError:
        click.echo("Admin username already exists.")


# -------------------------
# Helpers
# -------------------------

def utc_now():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def get_source_ip():
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def truncate(value, max_len=500):
    if value is None:
        return None
    value = str(value)
    if len(value) > max_len:
        return value[:max_len] + "...[truncated]"
    return value


def classify_attack(path=None, query=None, user_agent=None, details=None):
    text = " ".join([
        path or "",
        query or "",
        user_agent or "",
        details or "",
    ]).lower()

    sql_keywords = [
        "' or",
        "\" or",
        "union select",
        "information_schema",
        "drop table",
        "--",
        "/*",
        "sleep(",
        "benchmark(",
    ]

    xss_keywords = [
        "<script",
        "javascript:",
        "onerror=",
        "onload=",
        "<img",
        "%3cscript",
    ]

    traversal_keywords = [
        "../",
        "..\\",
        "%2e%2e",
        "/etc/passwd",
        "boot.ini",
        "win.ini",
    ]

    scanner_keywords = [
        "nikto",
        "sqlmap",
        "nmap",
        "dirbuster",
        "gobuster",
        "ffuf",
        "wpscan",
        "masscan",
    ]

    honeypot_keywords = [
        ".env",
        "phpmyadmin",
        "wp-admin",
        "wp-login",
        "backup",
        ".git",
        "server-status",
        "debug",
        "config.php",
        "admin-old",
    ]

    if any(k in text for k in sql_keywords):
        return "sql_injection_attempt"

    if any(k in text for k in xss_keywords):
        return "xss_attempt"

    if any(k in text for k in traversal_keywords):
        return "directory_traversal_attempt"

    if any(k in text for k in scanner_keywords):
        return "scanner_activity"

    if any(k in text for k in honeypot_keywords):
        return "web_honeypot_hit"

    return "normal"


def write_json_log(log_file, data):
    os.makedirs(os.path.dirname(log_file), exist_ok=True)
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(data, ensure_ascii=False) + "\n")


def log_event(event_type, username=None, status_code=None, details=None, log_file=None):
    path = request.path if request else None
    query = request.query_string.decode(errors="ignore") if request else None
    user_agent = request.headers.get("User-Agent") if request else None

    category = classify_attack(
        path=path,
        query=query,
        user_agent=user_agent,
        details=details
    )

    event = {
        "timestamp": utc_now(),
        "event_type": event_type,
        "username": username or session.get("username"),
        "source_ip": get_source_ip() if request else None,
        "user_agent": truncate(user_agent),
        "method": request.method if request else None,
        "path": truncate(path),
        "query_string": truncate(query),
        "status_code": status_code,
        "possible_attack_category": category,
        "details": truncate(details),
    }

    write_json_log(log_file or APP_LOG, event)

    try:
        db = get_db()
        db.execute(
            """
            INSERT INTO security_events (
                event_type,
                username,
                source_ip,
                user_agent,
                method,
                path,
                query_string,
                status_code,
                possible_attack_category,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["event_type"],
                event["username"],
                event["source_ip"],
                event["user_agent"],
                event["method"],
                event["path"],
                event["query_string"],
                event["status_code"],
                event["possible_attack_category"],
                event["details"],
                event["timestamp"],
            )
        )
        db.commit()
    except Exception:
        # Logging must never break the website.
        pass


def valid_username(username):
    if not username:
        return False
    if len(username) > MAX_USERNAME_LENGTH:
        return False
    return re.match(r"^[a-zA-Z0-9_]{3,30}$", username) is not None


def allowed_file(filename):
    if "." not in filename:
        return False
    extension = filename.rsplit(".", 1)[1].lower()
    return extension in ALLOWED_EXTENSIONS


def current_user():
    if "user_id" not in session:
        return None

    db = get_db()
    return db.execute(
        "SELECT * FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            log_event("unauthenticated_access", status_code=401)
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped_view


def admin_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        user = current_user()

        if user is None:
            log_event("admin_access_without_login", status_code=401)
            abort(401)

        if user["role"] != "admin":
            log_event(
                "admin_access_denied",
                username=user["username"],
                status_code=403,
                details="Non-admin user tried to access admin panel"
            )
            abort(403)

        return view(*args, **kwargs)
    return wrapped_view


# -------------------------
# CSRF
# -------------------------

def generate_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = uuid.uuid4().hex
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = generate_csrf_token


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf_token")
        form_token = request.form.get("_csrf_token")

        if not token or not form_token or token != form_token:
            log_event(
                "csrf_validation_failed",
                status_code=400,
                details="Invalid or missing CSRF token"
            )
            abort(400)


@app.after_request
def after_request_logging(response):
    category = classify_attack(
        path=request.path,
        query=request.query_string.decode(errors="ignore"),
        user_agent=request.headers.get("User-Agent")
    )

    if category != "normal" and response.status_code != 200:
        log_event(
            "suspicious_request",
            status_code=response.status_code,
            details=f"Category: {category}"
        )

    return response


# -------------------------
# Routes: Normal Web App
# -------------------------

@app.route("/")
def index():
    return render_template("index.html", user=current_user())


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        display_name = request.form.get("display_name", "").strip()

        if not valid_username(username):
            log_event(
                "registration_failed",
                username=username,
                status_code=400,
                details="Invalid username"
            )
            flash("Invalid username. Use 3-30 letters, numbers, or underscore.")
            return render_template("register.html"), 400

        if len(password) < 8:
            log_event(
                "registration_failed",
                username=username,
                status_code=400,
                details="Password too short"
            )
            flash("Password must be at least 8 characters.")
            return render_template("register.html"), 400

        if len(display_name) > MAX_DISPLAY_NAME_LENGTH:
            display_name = display_name[:MAX_DISPLAY_NAME_LENGTH]

        db = get_db()

        try:
            db.execute(
                """
                INSERT INTO users (
                    username,
                    password_hash,
                    role,
                    enabled,
                    display_name,
                    created_at
                )
                VALUES (?, ?, 'user', 1, ?, ?)
                """,
                (
                    username,
                    generate_password_hash(password),
                    display_name,
                    utc_now(),
                )
            )
            db.commit()

            log_event(
                "registration_success",
                username=username,
                status_code=201,
                details="New user registered"
            )

            flash("Registration successful. You can now log in.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            log_event(
                "registration_failed",
                username=username,
                status_code=409,
                details="Username already exists"
            )
            flash("Registration failed.")
            return render_template("register.html"), 409

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user is None:
            log_event(
                "login_failed",
                username=username,
                status_code=401,
                details="Unknown username"
            )
            flash("Invalid username or password.")
            return render_template("login.html"), 401

        if user["enabled"] != 1:
            log_event(
                "disabled_account_login_attempt",
                username=username,
                status_code=403,
                details="Disabled account tried to log in"
            )
            flash("Account disabled.")
            return render_template("login.html"), 403

        if not check_password_hash(user["password_hash"], password):
            log_event(
                "login_failed",
                username=username,
                status_code=401,
                details="Wrong password"
            )
            flash("Invalid username or password.")
            return render_template("login.html"), 401

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        generate_csrf_token()

        log_event(
            "login_success",
            username=username,
            status_code=200,
            details="User logged in"
        )

        return redirect(url_for("profile"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    username = session.get("username")
    session.clear()
    log_event(
        "logout",
        username=username,
        status_code=200,
        details="User logged out"
    )
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = current_user()

    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()
        bio = request.form.get("bio", "").strip()

        display_name = display_name[:MAX_DISPLAY_NAME_LENGTH]
        bio = bio[:MAX_BIO_LENGTH]

        db = get_db()
        db.execute(
            """
            UPDATE users
            SET display_name = ?, bio = ?
            WHERE id = ?
            """,
            (display_name, bio, user["id"])
        )
        db.commit()

        log_event(
            "profile_update",
            username=user["username"],
            status_code=200,
            details="User updated profile"
        )

        flash("Profile updated.")
        return redirect(url_for("profile"))

    return render_template("profile.html", user=user)


@app.route("/profile/avatar", methods=["POST"])
@login_required
def upload_avatar():
    user = current_user()

    if "avatar" not in request.files:
        log_event(
            "avatar_upload_failed",
            username=user["username"],
            status_code=400,
            details="No file field"
        )
        flash("No file uploaded.")
        return redirect(url_for("profile"))

    file = request.files["avatar"]

    if file.filename == "":
        log_event(
            "avatar_upload_failed",
            username=user["username"],
            status_code=400,
            details="Empty filename"
        )
        flash("No file selected.")
        return redirect(url_for("profile"))

    original_filename = secure_filename(file.filename)

    if not allowed_file(original_filename):
        log_event(
            "avatar_upload_rejected",
            username=user["username"],
            status_code=400,
            details=f"Rejected filename: {original_filename}"
        )
        flash("Invalid file type. Allowed: jpg, jpeg, png, gif.")
        return redirect(url_for("profile"))

    extension = original_filename.rsplit(".", 1)[1].lower()
    stored_filename = f"{uuid.uuid4().hex}.{extension}"
    save_path = os.path.join(UPLOAD_DIR, stored_filename)

    file.save(save_path)

    db = get_db()
    db.execute(
        "UPDATE users SET avatar_filename = ? WHERE id = ?",
        (stored_filename, user["id"])
    )
    db.commit()

    log_event(
        "avatar_upload_success",
        username=user["username"],
        status_code=200,
        details=f"Original: {original_filename}, Stored: {stored_filename}"
    )

    flash("Avatar uploaded.")
    return redirect(url_for("profile"))


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # Nginx serves uploads on the VM. This route is mainly useful for local VS Code testing.
    return send_from_directory(UPLOAD_DIR, filename)


@app.route("/admin")
@admin_required
def admin():
    user = current_user()
    db = get_db()
    users = db.execute(
        """
        SELECT id, username, role, enabled, display_name, created_at
        FROM users
        ORDER BY id ASC
        """
    ).fetchall()

    log_event(
        "admin_panel_view",
        username=user["username"],
        status_code=200,
        details="Admin viewed users"
    )

    return render_template("admin.html", user=user, users=users)


@app.route("/admin/users/<int:user_id>/enable", methods=["POST"])
@admin_required
def enable_user(user_id):
    admin_user = current_user()

    db = get_db()
    db.execute(
        "UPDATE users SET enabled = 1 WHERE id = ?",
        (user_id,)
    )
    db.commit()

    log_event(
        "admin_enable_user",
        username=admin_user["username"],
        status_code=200,
        details=f"Enabled user ID {user_id}"
    )

    flash("User enabled.")
    return redirect(url_for("admin"))


@app.route("/admin/users/<int:user_id>/disable", methods=["POST"])
@admin_required
def disable_user(user_id):
    admin_user = current_user()

    if user_id == admin_user["id"]:
        log_event(
            "admin_disable_self_blocked",
            username=admin_user["username"],
            status_code=400,
            details="Admin tried to disable own account"
        )
        flash("You cannot disable your own admin account.")
        return redirect(url_for("admin"))

    db = get_db()
    db.execute(
        "UPDATE users SET enabled = 0 WHERE id = ?",
        (user_id,)
    )
    db.commit()

    log_event(
        "admin_disable_user",
        username=admin_user["username"],
        status_code=200,
        details=f"Disabled user ID {user_id}"
    )

    flash("User disabled.")
    return redirect(url_for("admin"))


# -------------------------
# Integrated Web Honeypot
# -------------------------

@app.route("/.env")
@app.route("/backup.zip")
@app.route("/phpmyadmin")
@app.route("/debug")
@app.route("/admin-old")
@app.route("/server-status")
@app.route("/config.php")
@app.route("/.git/config")
@app.route("/wp-admin")
@app.route("/wp-login.php")
def integrated_web_honeypot():
    path = request.path

    log_event(
        "web_honeypot_hit",
        status_code=404,
        details=f"Honeypot route requested: {path}",
        log_file=WEB_HONEYPOT_LOG
    )

    if path == "/phpmyadmin":
        return """
        <!doctype html>
        <html>
        <head><title>phpMyAdmin</title></head>
        <body>
            <h2>phpMyAdmin</h2>
            <p>Access denied.</p>
        </body>
        </html>
        """, 403

    if path == "/.env":
        return "Forbidden", 403

    return "Not found", 404


# -------------------------
# Error handlers
# -------------------------

@app.errorhandler(400)
def bad_request(error):
    log_event("error_400", status_code=400, details="Bad request")
    return "Bad request", 400


@app.errorhandler(403)
def forbidden(error):
    log_event("error_403", status_code=403, details="Forbidden")
    return "Forbidden", 403


@app.errorhandler(404)
def not_found(error):
    log_event("error_404", status_code=404, details=f"Path not found: {request.path}")
    return "Not found", 404


@app.errorhandler(500)
def server_error(error):
    log_event("error_500", status_code=500, details="Internal server error")
    return "Internal server error", 500


if __name__ == "__main__":
    with app.app_context():
        init_database()
    app.run(host="127.0.0.1", port=8000, debug=False)
