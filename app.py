from flask import Flask, render_template, request, redirect, session, send_from_directory, abort
import sqlite3
import os
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

# ================== APP ==================
app = Flask(__name__)
app.secret_key = "super-secret-key"

DATABASE_FOLDER = "databases"
os.makedirs(DATABASE_FOLDER, exist_ok=True)

# ================== DATABASE ==================
def db():
    return sqlite3.connect("users.db", timeout=10, check_same_thread=False)

# ================== INIT DB ==================
with db() as conn:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            is_admin INTEGER DEFAULT 0,
            ip TEXT
        )
    """)
    conn.execute(
        "INSERT OR IGNORE INTO users (username, password, is_admin) VALUES (?,?,1)",
        ("admin", generate_password_hash("admin123"))
    )

# ================== LOG ==================
def log_user(action, username, ip, extra=""):
    with open("datauser.txt", "a", encoding="utf-8") as f:
        time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        f.write(f"[{action}] user={username} | ip={ip} | {extra} | time={time}\n")

# ================== ROUTES ==================
@app.route("/")
def index():
    if "user" not in session:
        return redirect("/auth")
    return redirect("/database")

# ================== AUTH ==================
@app.route("/auth", methods=["GET", "POST"])
def auth():
    if request.method == "POST":
        action = request.form.get("action")
        username = request.form.get("username")
        password = request.form.get("password")
        ip = request.remote_addr

        conn = db()
        cur = conn.cursor()

        if action == "register":
            try:
                cur.execute(
                    "INSERT INTO users (username, password, ip) VALUES (?,?,?)",
                    (username, generate_password_hash(password), ip)
                )
                conn.commit()
                session["user"] = username
                session["is_admin"] = False
                log_user("REGISTER", username, ip)
                return redirect("/database")
            except:
                return "Utilisateur déjà existant"

        if action == "login":
            cur.execute("SELECT password, is_admin FROM users WHERE username=?", (username,))
            row = cur.fetchone()
            if row and check_password_hash(row[0], password):
                session["user"] = username
                session["is_admin"] = bool(row[1])
                log_user("LOGIN", username, ip, "SUCCESS")
                return redirect("/database")
            else:
                log_user("LOGIN", username, ip, "FAILED")
                return "Identifiants incorrects"

    return render_template("auth.html")

# ================== DATABASE PAGE ==================
@app.route("/database")
def database_page():
    if "user" not in session:
        return redirect("/auth")
    return render_template("database.html")

# ================== DOWNLOAD ==================
@app.route("/download/<filename>")
def download_file(filename):
    if "user" not in session:
        return redirect("/auth")

    path = os.path.join(DATABASE_FOLDER, filename)
    if not os.path.isfile(path):
        abort(404)

    log_user("DOWNLOAD", session["user"], request.remote_addr, filename)
    return send_from_directory(DATABASE_FOLDER, filename, as_attachment=True)

# ================== LOGOUT ==================
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/auth")

# ================== RUN ==================
if __name__ == "__main__":
    app.run(debug=True)
