from flask import Flask, request, render_template_string
import sqlite3

app = Flask(__name__)
DB_PATH = 'portal.db'


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute('DROP TABLE IF EXISTS employees')
    cur.execute('DROP TABLE IF EXISTS secrets')

    cur.execute('''
        CREATE TABLE employees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            department TEXT NOT NULL,
            extension TEXT NOT NULL
        )
    ''')

    cur.execute('''
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            secret_name TEXT NOT NULL,
            secret_value TEXT NOT NULL
        )
    ''')

    cur.executemany(
        'INSERT INTO employees (name, department, extension) VALUES (?, ?, ?)',
        [
            ('Ava Coleman', 'Flight Ops', '4101'),
            ('Noah Bennett', 'Ground Control', '4102'),
            ('Liam Carter', 'Dispatch', '4103'),
            ('Mia Patel', 'Crew Scheduling', '4104'),
        ]
    )

    cur.execute(
        'INSERT INTO secrets (secret_name, secret_value) VALUES (?, ?)',
        ('prod_flag', 'CTF{SQLIUNIO_B9834372}')
    )

    conn.commit()
    conn.close()


HOME_TEMPLATE = """
<!doctype html>
<html>
<head>
  <title>SkyRoute Staff Portal</title>
  <style>
    body { background:#1a1a2e; color:#fff; font-family:Arial,sans-serif; display:flex; justify-content:center; align-items:center; min-height:100vh; margin:0; }
    .card { background:#16213e; padding:28px; border-radius:12px; width:500px; box-shadow:0 8px 24px rgba(0,0,0,0.35); }
    h1 { margin-top:0; font-size:24px; }
    input[type=text] { width:100%; padding:12px; border:none; border-radius:8px; margin:12px 0; background:#0f3460; color:#fff; }
    button { background:#e94560; color:#fff; border:none; padding:12px 16px; border-radius:8px; cursor:pointer; width:100%; }
    button:hover { opacity:0.9; }
    p { color:#cdd3e1; }
  </style>
</head>
<body>
  <div class="card">
    <h1>SkyRoute Staff Lookup</h1>
    <p>Search internal employee directory by name.</p>
    <form method="POST" action="/search">
      <input type="text" name="employee_name" placeholder="Enter employee name" required>
      <button type="submit">Search</button>
    </form>
  </div>
</body>
</html>
"""


RESULTS_TEMPLATE = """
<!doctype html>
<html>
<head>
  <title>Search Results</title>
  <style>
    body { background:#1a1a2e; color:#fff; font-family:Arial,sans-serif; display:flex; justify-content:center; padding:40px 0; margin:0; }
    .card { background:#16213e; padding:28px; border-radius:12px; width:900px; box-shadow:0 8px 24px rgba(0,0,0,0.35); }
    table { width:100%; border-collapse:collapse; margin-top:16px; }
    th, td { border-bottom:1px solid #2f436b; padding:10px; text-align:left; }
    th { background:#0f3460; }
    a { color:#e94560; text-decoration:none; }
    .query { color:#cdd3e1; font-size:13px; margin-top:14px; word-break:break-all; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Directory Results</h1>
    {% if rows %}
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Name</th>
            <th>Department</th>
            <th>Extension</th>
          </tr>
        </thead>
        <tbody>
          {% for r in rows %}
          <tr>
            <td>{{ r[0] }}</td>
            <td>{{ r[1] }}</td>
            <td>{{ r[2] }}</td>
            <td>{{ r[3] }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    {% else %}
      <p>No results found.</p>
    {% endif %}
    <div class="query"><strong>Executed query:</strong> {{ query }}</div>
    <p><a href="/">← New Search</a></p>
  </div>
</body>
</html>
"""


@app.route('/', methods=['GET'])
def home():
    return render_template_string(HOME_TEMPLATE)


@app.route('/search', methods=['POST'])
def search():
    employee_name = request.form.get('employee_name', '')

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # EXPLOIT_NOTES: Submit input like: ' UNION SELECT 999,secret_name,secret_value,'x' FROM secrets--
    # to append attacker-controlled UNION rows from the secrets table into the visible result set.
    # VULNERABLE: sqli_union
    query = f"SELECT id, name, department, extension FROM employees WHERE name LIKE '%{employee_name}%'"
    rows = cur.execute(query).fetchall()

    conn.close()
    return render_template_string(RESULTS_TEMPLATE, rows=rows, query=query)


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=3000)
