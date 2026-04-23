import sqlite3
from flask import Flask, request, render_template_string

app = Flask(__name__)
DB_PATH = 'eventvault.db'

INDEX_HTML = '''
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>EventVault Lookup</title>
  <style>
    body { background: #1a1a2e; font-family: Arial, sans-serif; color: #f1f1f1; margin: 0; }
    .card { max-width: 760px; margin: 70px auto; background: #22243a; padding: 28px; border-radius: 14px; box-shadow: 0 8px 30px rgba(0,0,0,.35); }
    h1 { margin-top: 0; }
    input[type=text] { width: 100%; padding: 12px; border-radius: 8px; border: 1px solid #444a72; background: #14162a; color: #fff; }
    button { margin-top: 12px; padding: 11px 16px; border: 0; border-radius: 8px; background: #5c7cfa; color: white; font-weight: bold; cursor: pointer; }
    table { width: 100%; margin-top: 20px; border-collapse: collapse; }
    th, td { border-bottom: 1px solid #3b3f66; text-align: left; padding: 10px; }
    a { color: #9ec5ff; }
  </style>
</head>
<body>
  <div class="card">
    <h1>EventVault Attendee Lookup</h1>
    <p>Search by attendee handle for quick registration desk verification.</p>
    <form action="/lookup" method="post">
      <input type="text" name="handle" placeholder="e.g. neo_ops" required />
      <button type="submit">Lookup Attendee</button>
    </form>
  </div>
</body>
</html>
'''

RESULT_HTML = '''
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Lookup Result</title>
  <style>
    body { background: #1a1a2e; font-family: Arial, sans-serif; color: #f1f1f1; margin: 0; }
    .card { max-width: 860px; margin: 70px auto; background: #22243a; padding: 28px; border-radius: 14px; box-shadow: 0 8px 30px rgba(0,0,0,.35); }
    table { width: 100%; margin-top: 20px; border-collapse: collapse; }
    th, td { border-bottom: 1px solid #3b3f66; text-align: left; padding: 10px; }
    .query { color: #a9b1d6; font-size: 13px; margin-top: 12px; word-break: break-all; }
    a { color: #9ec5ff; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Lookup Results</h1>
    {% if rows %}
    <table>
      <thead>
        <tr><th>ID</th><th>Handle</th><th>Full Name</th><th>Badge Level</th><th>Company</th></tr>
      </thead>
      <tbody>
      {% for r in rows %}
        <tr>
          <td>{{ r[0] }}</td>
          <td>{{ r[1] }}</td>
          <td>{{ r[2] }}</td>
          <td>{{ r[3] }}</td>
          <td>{{ r[4] }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}
      <p>No attendee records matched your lookup.</p>
    {% endif %}
    <div class="query">Executed SQL: {{ sql }}</div>
    <p><a href="/">← Back to search</a></p>
  </div>
</body>
</html>
'''

@app.get('/')
def index():
    return render_template_string(INDEX_HTML)

@app.post('/lookup')
def lookup():
    handle = request.form.get('handle', '')
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # EXPLOIT_NOTES: Inject a payload like ' UNION SELECT id,secret_name,secret_value,'x','y' FROM secrets--
    # to union rows from the secrets table into the attendee result set, which is rendered in HTML.
    # VULNERABLE: sqli_union
    sql = f"SELECT id, handle, full_name, badge_level, company FROM attendees WHERE handle = '{handle}'"
    try:
        cur.execute(sql)
        rows = cur.fetchall()
    except Exception as e:
        rows = [("error", "query_failed", str(e), "-", "-")]
    finally:
        conn.close()

    return render_template_string(RESULT_HTML, rows=rows, sql=sql)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)
