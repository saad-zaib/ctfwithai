const express = require('express');
const mysql = require('mysql');

const app = express();
const port = 3002;

const db = mysql.createConnection({
  host: process.env.DB_HOST || 'db',
  user: process.env.DB_USER || 'ctfuser',
  password: process.env.DB_PASSWORD || 'ctfpass',
  database: process.env.DB_NAME || 'ctfdb'
});

db.connect((err) => {
  if (err) {
    console.error('DB connection failed:', err.message);
    process.exit(1);
  }
  console.log('Connected to MySQL');
});

app.get('/', (req, res) => {
  res.send(`<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Northstar Directory</title>
  <style>
    body { margin:0; font-family: Arial, sans-serif; background:#0f0f1a; color:#fff; }
    .nav { background:#1e1e2e; padding:14px 24px; display:flex; gap:16px; align-items:center; }
    .brand { color:#7c3aed; font-weight:700; }
    .nav a { color:#fff; text-decoration:none; opacity:.9; }
    .container { max-width:820px; margin:40px auto; padding:0 16px; }
    .card { background:#1e1e2e; border-radius:12px; padding:24px; box-shadow: 0 10px 30px rgba(0,0,0,.25); }
    label { display:block; margin-bottom:8px; font-weight:600; }
    input { width:100%; padding:12px; border-radius:8px; border:1px solid #2a2a40; background:#121225; color:#fff; margin-bottom:12px; }
    button { background:#7c3aed; color:#fff; border:none; border-radius:8px; padding:10px 14px; cursor:pointer; }
    .hint { opacity:.8; margin-top:10px; }
  </style>
</head>
<body>
  <div class="nav">
    <div class="brand">Northstar Directory</div>
    <a href="/">Search</a>
  </div>
  <div class="container">
    <div class="card">
      <h1>Employee Lookup</h1>
      <form method="GET" action="/users">
        <label for="id">Employee ID</label>
        <input id="id" name="id" placeholder="Enter numeric employee ID" />
        <button type="submit">Search</button>
      </form>
      <p class="hint">Use the search to view employee profile records.</p>
    </div>
  </div>
</body>
</html>`);
});

app.get('/users', (req, res) => {
  const id = req.query.id || '1';
  const query = 'SELECT id, username, email FROM users WHERE id=' + id;

  db.query(query, (err, rows) => {
    if (err) {
      return res.status(500).json({ error: err.sqlMessage, query });
    }
    res.json({ query, results: rows });
  });
});

app.listen(port, () => {
  console.log(`Lab listening on ${port}`);
});