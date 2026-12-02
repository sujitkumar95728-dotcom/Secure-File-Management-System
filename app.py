import os, sqlite3, uuid, io
from datetime import datetime
from functools import wraps
from pathlib import Path

import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "app.db"
STORAGE = ROOT / "storage"
STORAGE.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-development-secret")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB demo limit
ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "csv", "docx", "xlsx"}

def get_key():
    key_path = ROOT / "encryption.key"
    env_key = os.environ.get("FILE_ENCRYPTION_KEY")
    if env_key:
        return env_key.encode()
    if not key_path.exists():
        key_path.write_bytes(Fernet.generate_key())
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    return key_path.read_bytes()

cipher = Fernet(get_key())

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            size INTEGER NOT NULL,
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY(owner_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS shares (
            file_id TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            permission TEXT NOT NULL DEFAULT 'read',
            PRIMARY KEY(file_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """)

def log_action(action, details):
    with db() as con:
        con.execute(
            "INSERT INTO audit(user_id, action, details, created_at) VALUES(?,?,?,?)",
            (session.get("user_id"), action, details[:250], datetime.utcnow().isoformat(timespec="seconds"))
        )

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def allowed_file(name):
    return "." in name and name.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def can_access(file_id, user_id):
    with db() as con:
        return con.execute("""
            SELECT f.*, u.username AS owner_name,
                   CASE WHEN f.owner_id = ? THEN 'owner' ELSE s.permission END AS access
            FROM files f JOIN users u ON u.id=f.owner_id
            LEFT JOIN shares s ON s.file_id=f.id AND s.user_id=?
            WHERE f.id=? AND (f.owner_id=? OR s.user_id=?)
        """, (user_id, user_id, file_id, user_id, user_id)).fetchone()

@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8:
            flash("Username must be 3+ characters and password 8+ characters.")
            return render_template("register.html")
        try:
            with db() as con:
                con.execute(
                    "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                    (username, generate_password_hash(password), datetime.utcnow().isoformat(timespec="seconds"))
                )
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That username is already taken.")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            log_action("LOGIN_FAILED", f"Failed login for username: {username}")
            flash("Invalid username or password.")
            return render_template("login.html")
        if user["totp_enabled"]:
            session["pending_2fa_user"] = user["id"]
            return redirect(url_for("verify_2fa"))
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        log_action("LOGIN", "User logged in")
        return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/logout")
def logout():
    if session.get("user_id"):
        log_action("LOGOUT", "User logged out")
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    with db() as con:
        rows = con.execute("""
            SELECT DISTINCT f.*, u.username AS owner_name,
            CASE WHEN f.owner_id=? THEN 'owner' ELSE s.permission END AS access
            FROM files f JOIN users u ON u.id=f.owner_id
            LEFT JOIN shares s ON s.file_id=f.id AND s.user_id=?
            WHERE f.owner_id=? OR s.user_id=?
            ORDER BY f.uploaded_at DESC
        """, (uid, uid, uid, uid)).fetchall()
        user = con.execute("SELECT totp_enabled FROM users WHERE id=?", (uid,)).fetchone()
    return render_template("dashboard.html", files=rows, totp_enabled=user["totp_enabled"])

@app.route("/upload", methods=["POST"])
@login_required
def upload():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("Choose a file first.")
        return redirect(url_for("dashboard"))
    safe_name = secure_filename(uploaded.filename)
    if not safe_name or not allowed_file(safe_name):
        log_action("UPLOAD_BLOCKED", f"Blocked file type: {uploaded.filename}")
        flash("File type not allowed. Allowed: " + ", ".join(sorted(ALLOWED_EXTENSIONS)))
        return redirect(url_for("dashboard"))
    raw = uploaded.read()
    if not raw:
        flash("Empty files are not accepted.")
        return redirect(url_for("dashboard"))
    file_id = str(uuid.uuid4())
    stored_name = file_id + ".enc"
    try:
        (STORAGE / stored_name).write_bytes(cipher.encrypt(raw))
    except Exception:
        flash("Could not encrypt and save the file.")
        return redirect(url_for("dashboard"))
    with db() as con:
        con.execute(
            "INSERT INTO files(id,owner_id,original_name,stored_name,size,uploaded_at) VALUES(?,?,?,?,?,?)",
            (file_id, session["user_id"], safe_name, stored_name, len(raw), datetime.utcnow().isoformat(timespec="seconds"))
        )
    log_action("UPLOAD", f"Encrypted upload: {safe_name} ({len(raw)} bytes)")
    flash("File uploaded and encrypted successfully.")
    return redirect(url_for("dashboard"))

@app.route("/download/<file_id>")
@login_required
def download(file_id):
    record = can_access(file_id, session["user_id"])
    if not record:
        log_action("ACCESS_DENIED", f"Unauthorized download attempt: {file_id}")
        abort(403)
    path = STORAGE / record["stored_name"]
    try:
        decrypted = cipher.decrypt(path.read_bytes())
    except (OSError, InvalidToken):
        log_action("DECRYPTION_ERROR", f"Could not decrypt file: {file_id}")
        abort(500)
    log_action("DOWNLOAD", f"Downloaded: {record['original_name']}")
    return send_file(io.BytesIO(decrypted), as_attachment=True, download_name=record["original_name"])

@app.route("/delete/<file_id>", methods=["POST"])
@login_required
def delete(file_id):
    with db() as con:
        record = con.execute("SELECT * FROM files WHERE id=? AND owner_id=?", (file_id, session["user_id"])).fetchone()
        if not record:
            abort(403)
        con.execute("DELETE FROM shares WHERE file_id=?", (file_id,))
        con.execute("DELETE FROM files WHERE id=?", (file_id,))
    try:
        (STORAGE / record["stored_name"]).unlink(missing_ok=True)
    except OSError:
        pass
    log_action("DELETE", f"Deleted: {record['original_name']}")
    flash("File deleted.")
    return redirect(url_for("dashboard"))

@app.route("/share/<file_id>", methods=["POST"])
@login_required
def share(file_id):
    with db() as con:
        record = con.execute("SELECT id FROM files WHERE id=? AND owner_id=?", (file_id, session["user_id"])).fetchone()
        target = con.execute("SELECT id FROM users WHERE username=?", (request.form.get("username", "").strip(),)).fetchone()
        if not record or not target or target["id"] == session["user_id"]:
            flash("Check the file and recipient username. Only the owner can share.")
            return redirect(url_for("dashboard"))
        con.execute("INSERT OR REPLACE INTO shares(file_id,user_id,permission) VALUES(?,?,'read')", (file_id, target["id"]))
    log_action("SHARE", f"Shared file {file_id} with user id {target['id']} (read-only)")
    flash("Read-only access granted.")
    return redirect(url_for("dashboard"))

@app.route("/security/2fa")
@login_required
def setup_2fa():
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if user["totp_enabled"]:
        flash("Two-factor authentication is already enabled.")
        return redirect(url_for("dashboard"))
    if not user["totp_secret"]:
        secret = pyotp.random_base32()
        with db() as con:
            con.execute("UPDATE users SET totp_secret=? WHERE id=?", (secret, session["user_id"]))
    else:
        secret = user["totp_secret"]
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name="Secure File Manager")
    qr = qrcode.make(uri)
    output = io.BytesIO()
    qr.save(output, format="PNG")
    import base64
    qr_data = base64.b64encode(output.getvalue()).decode()
    return render_template("setup_2fa.html", qr_data=qr_data, secret=secret)

@app.route("/security/2fa/enable", methods=["POST"])
@login_required
def enable_2fa():
    code = request.form.get("code", "").strip()
    with db() as con:
        user = con.execute("SELECT totp_secret FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if user and user["totp_secret"] and pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
        with db() as con:
            con.execute("UPDATE users SET totp_enabled=1 WHERE id=?", (session["user_id"],))
        log_action("2FA_ENABLED", "Two-factor authentication enabled")
        flash("2FA enabled. Use your authenticator app at next login.")
    else:
        flash("Invalid code. Try again.")
    return redirect(url_for("dashboard"))

@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    uid = session.get("pending_2fa_user")
    if not uid:
        return redirect(url_for("login"))
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if user and pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
            session.pop("pending_2fa_user", None)
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            log_action("LOGIN_2FA", "User completed 2FA login")
            return redirect(url_for("dashboard"))
        flash("Invalid authentication code.")
    return render_template("verify_2fa.html")

@app.route("/audit")
@login_required
def audit():
    with db() as con:
        rows = con.execute("SELECT * FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 100", (session["user_id"],)).fetchall()
    return render_template("audit.html", rows=rows)

@app.errorhandler(413)
def too_large(_):
    flash("File is larger than the 10 MB demo limit.")
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
