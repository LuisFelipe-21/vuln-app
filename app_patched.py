# app_patched.py
import os
import sqlite3
from flask import Flask, request, render_template, session, redirect, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, SubmitField, HiddenField
from wtforms.validators import DataRequired
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# ----------------------------
# PROMETHEUS (AÑADIDO AQUÍ)
# ----------------------------
from prometheus_client import Counter, generate_latest, CONTENT_TYPE_LATEST

# Definir métricas
REQUEST_COUNT = Counter(
    "app_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "http_status"]
)

# --------------------------------------------
# CONFIGURACIÓN BASE
# --------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "CAMBIA_ESTA_CLAVE_INSEGURA")

# CSRF y rate limit
csrf = CSRFProtect(app)
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["100 per hour", "20 per minute"]
)

# --------------------------------------------
# REGISTRO DE MÉTRICAS EN CADA REQUEST
# --------------------------------------------
@app.after_request
def after_request(response):
    try:
        REQUEST_COUNT.labels(
            method=request.method,
            endpoint=request.path,
            http_status=response.status_code
        ).inc()
    except Exception:
        pass
    return response

# --------------------------------------------
# ENDPOINT /metrics
# --------------------------------------------
@app.route("/metrics")
def metrics():
    resp = generate_latest()
    return (resp, 200, {"Content-Type": CONTENT_TYPE_LATEST})

# --------------------------------------------
# DB CONN
# --------------------------------------------
def get_db_connection():
    conn = sqlite3.connect("database.db", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

# Formularios
class LoginForm(FlaskForm):
    username = StringField("username", validators=[DataRequired()])
    password = PasswordField("password", validators=[DataRequired()])
    submit = SubmitField("Login")

class DeleteForm(FlaskForm):
    task_id = HiddenField("task_id", validators=[DataRequired()])
    submit = SubmitField("Delete")

@app.route("/")
def index():
    return "Welcome to the patched Task Manager Application!"

# --------------------------------------------
# LOGIN
# --------------------------------------------
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    form = LoginForm()

    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data

        conn = get_db_connection()
        query = "SELECT * FROM users WHERE username = ?"
        user = conn.execute(query, (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid username or password!", "error")
            return redirect(url_for("login"))

    return render_template("login.html", form=form)

# --------------------------------------------
# DASHBOARD
# --------------------------------------------
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    conn = get_db_connection()
    tasks = conn.execute("SELECT * FROM tasks WHERE user_id = ?", (user_id,)).fetchall()
    conn.close()

    delete_form = DeleteForm()
    return render_template("dashboard.html", tasks=tasks, delete_form=delete_form)

# --------------------------------------------
# ADD TASK
# --------------------------------------------
@app.route("/add_task", methods=["POST"])
@csrf.exempt
def add_task():
    if "user_id" not in session:
        return redirect(url_for("login"))

    task = request.form.get("task")
    user_id = session["user_id"]

    conn = get_db_connection()
    conn.execute("INSERT INTO tasks (user_id, task) VALUES (?, ?)", (user_id, task))
    conn.commit()
    conn.close()

    return redirect(url_for("dashboard"))

# --------------------------------------------
# DELETE TASK
# --------------------------------------------
@app.route("/delete_task", methods=["POST"])
def delete_task():
    if "user_id" not in session:
        return redirect(url_for("login"))

    form = DeleteForm()
    if form.validate_on_submit():
        task_id = form.task_id.data
        conn = get_db_connection()
        conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        conn.commit()
        conn.close()

    return redirect(url_for("dashboard"))

# --------------------------------------------
# ADMIN PANEL
# --------------------------------------------
@app.route("/admin")
def admin():
    if "user_id" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    return "Welcome to the secure admin panel!"

# --------------------------------------------
# RUN APP
# --------------------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)

