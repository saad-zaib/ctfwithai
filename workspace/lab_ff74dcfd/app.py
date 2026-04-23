from flask import Flask, request, render_template_string, redirect, session
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "skyroute-dev-secret"
DB_PATH = "ops.db"


def init_db():
    first_time = not os.path.exists(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS secrets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_name TEXT NOT NULL,
            value TEXT NOT NULL
        )
    """)

    if first_time:
        cur.execute("INSERT INTO users (username, password, role) VALUES ('admin', 'AeroOps!2026', 'admin')")
        cur.execute("INSERT INTO users (username, password, role) VALUES ('operator', 'runway123', 'user')")
        cur.execute("INSERT INTO secrets (key_name, value) VALUES ('flag', 'CTF{azure_sqli_test}')")

    conn.commit()
    conn.close()


LOGIN_HTML = """
<!doctype html>
<html>
<head>
  <title>SkyRoute Ops Portal</title>
  <style>
    body { background:#1a1a2e; color:#fff; font-family:Arial,sans-serif; margin:0; }
    .wrap { min-height:100vh; display:flex; align-items:center; justify-content:center; }
    .card { background:#16213e; width:380px; padding:28px; border-radius:12px; box-shadow:0 10px 25px rgba(0,0,0,.35); }
    h2 { margin-top:0; text-align:center; }
    input { width:100%; padding:11px; margin:8px 0; border:none; border-radius:8px; }
    button { width:100%; padding:11px; margin-top:10px; border:none; border-radius:8px; background:#0f3460; color:#fff; font-weight:bold; cursor:pointer; }
    .error { color:#ff7b7b; text-align:center; margin-top:10px; }
    .note { opacity:.85; font-size:12px; text-align:center; margin-top:12px; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h2>SkyRoute Ops Portal</h2>
    <form method="POST" action="/login">
      <input type="text" name="username" placeholder="Username" required>
      <input type="password" name="password" placeholder="Password" required>
      <button type="submit">Sign In</button>
    </form>
    {% if error %}<div class="error">{{ error }}</div>{% endif %}
    <div class="note">Authorized flight operations personnel only.</div>
  </div>
</div>
</body>
</html>
"""

DASHBOARD_HTML = """
<!doctype html>
<html>
<head>
  <title>Operations Dashboard</title>
  <style>
    body { background:#1a1a2e; color:#fff; font-family:Arial,sans-serif; margin:0; }
    .wrap { min-height:100vh; display:flex; align-items:center; justify-content:center; }
    .card { background:#16213e; width:560px; padding:28px; border-radius:12px; box-shadow:0 10px 25px rgba(0,0,0,.35); }
    h2 { margin-top:0; }
    .flag { margin-top:16px; padding:12px; border-radius:8px; background:#0f3460; font-weight:bold; }
    a { color:#7cc7ff; text-decoration:none; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h2>Welcome, {{ username }}</h2>
    <p>Role: {{ role }}</p>
    <p>System status: All routes operational.</p>
    <div class="flag">Mission Token: {{ flag }}</div>
    <p style="margin-top:16px;"><a href="/logout">Log out</a></p>
  </div>
</div>
</body>
</html>
"""


@app.route('/', methods=['GET'])
def index():
    return render_template_string(LOGIN_HTML)


@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username', '')
    password = request.form.get('password', '')

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # EXPLOIT_NOTES: Inject a payload like ' OR 1=1 -- into username to comment out the password check and force a valid row.
    # VULNERABLE: sqli_auth_bypass
    query = f"SELECT username, role FROM users WHERE username='{username}' AND password='{password}'"
    cur.execute(query)
    row = cur.fetchone()
    conn.close()

    if row:
        session['username'] = row[0]
        session['role'] = row[1]
        return redirect('/dashboard')

    return render_template_string(LOGIN_HTML, error='Invalid credentials')


@app.route('/dashboard', methods=['GET'])
def dashboard():
    if 'username' not in session:
        return redirect('/')

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT value FROM secrets WHERE key_name='flag' LIMIT 1")
    flag_row = cur.fetchone()
    conn.close()

    flag = flag_row[0] if flag_row else 'N/A'
    return render_template_string(
        DASHBOARD_HTML,
        username=session.get('username'),
        role=session.get('role'),
        flag=flag
    )


@app.route('/logout', methods=['GET'])
def logout():
    session.clear()
    return redirect('/')


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=3000)
