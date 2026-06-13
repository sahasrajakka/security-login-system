from flask import Flask, render_template, request, redirect, session, url_for, flash
from flask_bcrypt import Bcrypt
import sqlite3
import re

app = Flask(__name__)
app.secret_key = "super_secret_key"

bcrypt = Bcrypt(app)

# =========================
# DATABASE SETUP
# =========================

def init_db():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT NOT NULL,
        password TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()

init_db()

# =========================
# INPUT VALIDATION
# =========================

def valid_email(email):
    pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    return re.match(pattern, email)

# =========================
# HOME
# =========================

@app.route("/")
def home():
    return redirect("/login")

# =========================
# REGISTER
# =========================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"].strip()
        email = request.form["email"].strip()
        password = request.form["password"]

        # Basic Validation
        if len(username) < 3:
            flash("Username too short")
            return redirect("/register")

        if not valid_email(email):
            flash("Invalid email")
            return redirect("/register")

        if len(password) < 6:
            flash("Password must be at least 6 characters")
            return redirect("/register")

        # Hash password
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        try:
            conn = sqlite3.connect("users.db")
            cursor = conn.cursor()

            # SQL Injection Safe (Parameterized Query)
            cursor.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (username, email, hashed_password)
            )

            conn.commit()
            conn.close()

            flash("Registration Successful!")
            return redirect("/login")

        except sqlite3.IntegrityError:
            flash("Username already exists")
            return redirect("/register")

    return render_template("register.html")

# =========================
# LOGIN
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        )

        user = cursor.fetchone()

        conn.close()

        if user and bcrypt.check_password_hash(user[3], password):

            # Session Management
            session["user"] = username

            flash("Login Successful")
            return redirect("/dashboard")

        else:
            flash("Invalid Credentials")
            return redirect("/login")

    return render_template("login.html")

# =========================
# DASHBOARD
# =========================

@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect("/login")

    return render_template(
        "dashboard.html",
        username=session["user"]
    )

# =========================
# LOGOUT
# =========================

@app.route("/logout")
def logout():

    session.pop("user", None)

    flash("Logged Out Successfully")
    return redirect("/login")

# =========================
# RUN APP
# =========================

if __name__ == "__main__":
    app.run(debug=True)