import sqlite3
from flask import Flask, request, render_template_string

app = Flask(__name__)
DB_PATH = 'library.db'


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute('DROP TABLE IF EXISTS members')
    cur.execute('DROP TABLE IF EXISTS secrets')

    cur.execute('''
        CREATE TABLE members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            full_name TEXT NOT NULL,
            membership_tier TEXT NOT NULL
        )
    ''')

    cur.execute('''
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            note TEXT NOT NULL,
            flag_value TEXT NOT NULL
        )
    ''')

    members = [
        ('alice', 'Alice Nguyen', 'Gold'),
        ('bruno', 'Bruno Hale', 'Silver'),
        ('chloe', 'Chloe Park', 'Platinum')
    ]

    cur.executemany(
        'INSERT INTO members (username, full_name, membership_tier) VALUES (?, ?, ?)',
        members
    )

    cur.execute(
        'INSERT INTO secrets (note, flag_value) VALUES (?, ?)',
        ('internal_audit_token', 'CTF{token_usage_test}')
    )

    conn.commit()
    conn.close()


HOME_HTML = """
<!DOCTYPE html>
<html>
<head>
  <title>City Library Member Lookup</title>
  <style>
    body {
      margin: 0;
      font-family: Arial, sans-serif;
      background: #1a1a2e;
      color: #fff;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .card {
      background: #16213e;
      padding: 28px;
      border-radius: 12px;
      width: 520px;
      box-shadow: 0 8px 24px rgba(0,0,0,0.35);
    }
    h1 { margin-top: 0; font-size: 24px; }
    p { color: #cfd3ff; }
    input[type=text] {
      width: 100%;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid #2b3765;
      background: #0f1733;
      color: #fff;
      margin-top: 10px;
      box-sizing: border-box;
    }
    button {
      margin-top: 14px;
      background: #e94560;
      color: white;
      border: none;
      padding: 11px 16px;
      border-radius: 8px;
      cursor: pointer;
    }
    a { color: #9bb1ff; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 16px;
      background: #0f1733;
      border-radius: 8px;
      overflow: hidden;
    }
    th, td {
      border-bottom: 1px solid #2b3765;
      padding: 10px;
      text-align: left;
      color: #f2f4ff;
    }
    th { background: #1d2952; }
  </style>
</head>
<body>
  <div class="card">
    <h1>City Library Member Lookup</h1>
    <p>Search by username to view membership profile.</p>
    <form method="POST" action="/lookup">
      <input type="text" name="username" placeholder="Enter username (e.g. alice)" required>
      <button type="submit">Lookup Member</button>
    </form>
    {% if results is not none %}
      <table>
        <tr>
          <th>ID</th>
          <th>Username</th>
          <th>Full Name</th>
          <th>Membership Tier</th>
        </tr>
        {% for row in results %}
        <tr>
          <td>{{ row[0] }}</td>
          <td>{{ row[1] }}</td>
          <td>{{ row[2] }}</td>
          <td>{{ row[3] }}</td>
        </tr>
        {% endfor %}
      </table>
      {% if results|length == 0 %}
        <p>No member found.</p>
      {% endif %}
    {% endif %}
  </div>
</body>
</html>
"""


@app.route('/', methods=['GET'])
def home():
    return render_template_string(HOME_HTML, results=None)


@app.route('/lookup', methods=['POST'])
def lookup():
    username = request.form.get('username', '')
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # EXPLOIT_NOTES: The username field is injected directly into the SQL string.
    # A payload like: ' UNION SELECT id, note, flag_value, 'leaked' FROM secrets--
    # will UNION rows from the secrets table into the result set rendered in HTML.
    # VULNERABLE: sqli_union
    query = f"SELECT id, username, full_name, membership_tier FROM members WHERE username = '{username}'"
    rows = cur.execute(query).fetchall()

    conn.close()
    return render_template_string(HOME_HTML, results=rows)


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=3000)
