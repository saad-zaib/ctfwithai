const express = require('express');
const bodyParser = require('body-parser');
const path = require('path');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3002;
const FLAG = process.env.FLAG || 'CTF{RACECOND_EB7CA0C7}';

app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

const USER_ID = 1;
const FLAG_THRESHOLD = 300;

app.get('/api/me', (req, res) => {
  db.get('SELECT id, username, balance FROM users WHERE id = ?', [USER_ID], (err, row) => {
    if (err) return res.status(500).json({ error: 'db_error' });
    const out = { id: row.id, username: row.username, balance: row.balance };
    if (row.balance >= FLAG_THRESHOLD) out.flag = FLAG;
    res.json(out);
  });
});

app.get('/api/coupon', (req, res) => {
  db.get('SELECT code, value, used FROM coupons WHERE id = 1', [], (err, row) => {
    if (err) return res.status(500).json({ error: 'db_error' });
    res.json(row);
  });
});

app.post('/redeem', (req, res) => {
  const { code } = req.body;
  if (!code) return res.status(400).json({ error: 'missing_code' });

  db.get('SELECT id, code, value, used FROM coupons WHERE code = ?', [code], (err, coupon) => {
    if (err) return res.status(500).json({ error: 'db_error_1' });
    if (!coupon) return res.status(404).json({ error: 'invalid_coupon' });
    if (coupon.used) return res.status(400).json({ error: 'already_used' });

    setTimeout(() => {
      db.run('UPDATE users SET balance = balance + ? WHERE id = ?', [coupon.value, USER_ID], function (err2) {
        if (err2) return res.status(500).json({ error: 'db_error_2' });

        db.run('UPDATE coupons SET used = 1 WHERE id = ?', [coupon.id], function (err3) {
          if (err3) return res.status(500).json({ error: 'db_error_3' });

          db.get('SELECT balance FROM users WHERE id = ?', [USER_ID], (err4, user) => {
            if (err4) return res.status(500).json({ error: 'db_error_4' });
            const response = { success: true, balance: user.balance };
            if (user.balance >= FLAG_THRESHOLD) response.flag = FLAG;
            res.json(response);
          });
        });
      });
    }, 200);
  });
});

app.post('/api/reset', (req, res) => {
  db.serialize(() => {
    db.run('UPDATE users SET balance = 100 WHERE id = 1');
    db.run("UPDATE coupons SET used = 0 WHERE code = 'GIFT-100'");
    res.json({ ok: true });
  });
});

app.listen(PORT, () => {
  console.log(`Listening on ${PORT}`);
});