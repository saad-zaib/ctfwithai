from flask import Flask, request, render_template_string
import sqlite3

app = Flask(__name__)
DB_PATH = 'lab.db'

INDEX_HTML = """
<!doctype html>
<html>
<head>
  <title>Team Directory Portal</title>
  <style>
    body { background:#1a1a2e; color:#eaeaea; font-family:Arial, sans-serif; margin:0; }
    .wrap { min-height:100vh; display:flex; align-items:center; justify-content:center; }
    .card { background:#16213e; padding:28px; border-radius:12px; width:520px; box-shadow:0 6px 20px rgba(0,0,0,.35); }
    h1 { margin-top:0; font-size:24px; }
    p { color:#cfcfe8; }
    input[type=text] { width:100%; padding:10px; margin:8px 0 14px; border-radius:8px; border:1px solid #3b3b61; background:#0f3460; color:#fff; }
    button { background:#e94560; color:#fff; border:none; padding:10px 14px; border-radius:8px; cursor:pointer; }
    button:hover { opacity:.92; }
    .result { margin-top:18px; background:#0f3460; border-radius:8px; padding:12px; }
    .row { padding:8px 0; border-bottom:1px solid #2e4a73; }
    .row:last-child { border-bottom:none; }
    a { color:#8ecaff; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Team Directory Portal</h1>
      <p>Search internal team members by username.</p>
      <form action="/search" method="POST">
        <label>Username</label>
        <input type="text" name="username" placeholder="e.g. jdoe" required>
        <button type="submit">Search Directory</button>
      </form>
      {% if results is not none %}
      <div class="result">
        {% if results %}
          {% for r in results %}
            <div class="row">
              <strong>{{ r[0] }}</strong><br>
              {{ r[1] }}
            </div>
          {% endfor %}
        {% else %}
          <div>No matching records found.</div>
        {% endif %}
      </div>
      {% endif %}
    </div>
  </div>
</body>
</html>
"""

@app.route('/', methods=['GET'])
def home():
    return render_template_string(INDEX_HTML, results=None)

@app.route('/search', methods=['POST'])
def search():
    username = request.form.get('username', '')
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # EXPLOIT_NOTES: The username input is concatenated directly into SQL. An attacker can inject a payload like
    # ' UNION SELECT secret_key, secret_value FROM secrets --
    # to merge rows from the secrets table into the displayed result list and reveal the flag.
    # VULNERABLE: sqli_union
    sql = "SELECT username, full_name FROM employees WHERE username = '" + username + "'"
    rows = cur.execute(sql).fetchall()

    conn.close()
    return render_template_string(INDEX_HTML, results=rows)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)
