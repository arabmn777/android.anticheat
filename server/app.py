import os, secrets, sqlite3, json
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, request, jsonify, redirect, url_for, session, abort, render_template_string

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-this")
DB = os.environ.get("DATABASE_PATH", "mobileguard.sqlite3")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "change-me-now")

def connect():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

with connect() as c:
    c.execute("CREATE TABLE IF NOT EXISTS checks (token TEXT PRIMARY KEY, created_at TEXT, label TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, received_at TEXT, payload TEXT)")

def admin_only(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

@app.get("/")
def home():
    return "<h2>MobileGuard FF API</h2><a href='/admin'>Админ-панель</a>"

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("password") == ADMIN_PASSWORD:
            session["admin"] = True
            return redirect(url_for("admin"))
        return "Неверный пароль", 401
    return "<form method=post><h2>Вход администратора</h2><input name=password type=password><button>Войти</button></form>"

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.get("/admin")
@admin_only
def admin():
    with connect() as c:
        rows = c.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()
    table = "".join(
        f"<tr><td>{r['received_at']}</td><td>{r['token']}</td><td><a href='/report/{r['id']}'>отчёт #{r['id']}</a></td></tr>"
        for r in rows
    )
    return f"""<h1>MobileGuard FF</h1><a href='/logout'>Выйти</a>
    <form method=post action='/create'><input name=label placeholder='Игрок / примечание'><button>Создать токен проверки</button></form>
    <h2>Отчёты</h2><table border=1 cellpadding=6><tr><th>Дата</th><th>Токен</th><th></th></tr>{table}</table>"""

@app.post("/create")
@admin_only
def create():
    token = secrets.token_urlsafe(18)
    label = request.form.get("label", "Игрок")[:100]
    with connect() as c:
        c.execute("INSERT INTO checks VALUES (?, ?, ?)", (token, datetime.now(timezone.utc).isoformat(), label))
    return f"Токен создан: <b>{token}</b><p>Введи его в приложении игрока.</p><a href='/admin'>Назад</a>"

@app.post("/api/mobile-report")
def mobile_report():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify(error="invalid_json"), 400

    token = data.get("token")
    if not isinstance(token, str) or not token or len(token) > 100:
        return jsonify(error="invalid_token"), 400

    if not isinstance(data.get("device"), dict):
        return jsonify(error="invalid_device"), 400

    if not isinstance(data.get("games"), list):
        return jsonify(error="invalid_games"), 400

    if not isinstance(data.get("heuristic_flags"), list):
        return jsonify(error="invalid_flags"), 400

    if not isinstance(data.get("installed_apps"), list):
        return jsonify(error="invalid_apps"), 400

    if len(data["installed_apps"]) > 5000:
        return jsonify(error="too_many_apps"), 400

    with connect() as c:
        if not c.execute("SELECT 1 FROM checks WHERE token=?", (token,)).fetchone():
            return jsonify(error="invalid_token"), 403

        c.execute(
            "INSERT INTO reports(token, received_at, payload) VALUES (?, ?, ?)",
            (token, datetime.now(timezone.utc).isoformat(),
             json.dumps(data, ensure_ascii=False))
        )

    return jsonify(ok=True), 201


@app.get("/report/<int:report_id>")
@admin_only
def report(report_id):
    with connect() as c:
        row = c.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    if not row:
        abort(404)
    p = json.loads(row["payload"])
    return render_template_string("""
    <h1>Отчёт #{{rid}}</h1><p>Получен: {{date}}</p>
    <h2>Устройство</h2><pre>{{device}}</pre>
    <h2>Free Fire / MAX</h2><pre>{{games}}</pre>
    <h2>Эвристические совпадения — не доказательство читерства</h2><pre>{{flags}}</pre>
    <p>Установлено приложений: {{count}}</p><p>{{limits}}</p><a href='/admin'>Назад</a>
    """, rid=report_id, date=row["received_at"],
        device=json.dumps(p.get("device", {}), ensure_ascii=False, indent=2),
        games=json.dumps(p.get("games", []), ensure_ascii=False, indent=2),
        flags=json.dumps(p.get("heuristic_flags", []), ensure_ascii=False, indent=2),
        count=p.get("installed_app_count", "?"), limits=p.get("limitations", ""))
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
