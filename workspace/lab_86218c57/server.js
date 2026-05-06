import express from 'express';
import bodyParser from 'body-parser';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import { nanoid } from 'nanoid';

const app = express();
app.use(bodyParser.json());

const adapter = new JSONFile('db.json');
const db = new Low(adapter, { users: [], sessions: [], coupons: [] });
await db.read();

const PORT = process.env.PORT || 3002;
const FLAG = 'CTF{RACECOND_CE198222}';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  await db.read();
  const session = db.data.sessions.find((s) => s.token === token);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });
  const user = db.data.users.find((u) => u.id === session.userId);
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  req.user = user;
  next();
}

app.get('/', (req, res) => {
  res.send(`<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CouponHub</title>
  <style>
    body { margin: 0; font-family: Arial, sans-serif; background: #0f0f1a; color: #fff; }
    .nav { background: #141427; padding: 14px 22px; display: flex; gap: 20px; align-items: center; }
    .brand { font-weight: 700; color: #7c3aed; }
    .link { color: #ddd; text-decoration: none; }
    .wrap { max-width: 900px; margin: 32px auto; padding: 0 16px; }
    .card { background: #1e1e2e; border-radius: 12px; padding: 20px; margin-bottom: 18px; box-shadow: 0 8px 24px rgba(0,0,0,.25); }
    h1, h2 { margin-top: 0; }
    label { display: block; margin: 10px 0 6px; color: #cfcfe6; }
    input { width: 100%; padding: 10px; border-radius: 8px; border: 1px solid #33334a; background: #121222; color: #fff; }
    button { margin-top: 12px; background: #7c3aed; color: #fff; border: 0; padding: 10px 14px; border-radius: 8px; cursor: pointer; }
    .msg { margin-top: 10px; padding: 10px; border-radius: 8px; background: #171728; color: #d8d8ff; white-space: pre-wrap; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
    @media (max-width: 800px) { .grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div class="nav">
    <div class="brand">CouponHub</div>
    <a class="link" href="#register">Register</a>
    <a class="link" href="#login">Login</a>
    <a class="link" href="#redeem">Redeem</a>
    <a class="link" href="#account">Account</a>
  </div>
  <div class="wrap">
    <div class="card">
      <h1>Rewards Redemption Portal</h1>
      <p>Manage your member account and redeem promotional credits.</p>
    </div>
    <div class="grid">
      <div class="card" id="register">
        <h2>Create Account</h2>
        <label for="regUser">Username</label>
        <input id="regUser" placeholder="Enter a username" />
        <label for="regPass">Password</label>
        <input id="regPass" type="password" placeholder="Create a password" />
        <button onclick="registerUser()">Register</button>
        <div class="msg" id="regMsg"></div>
      </div>
      <div class="card" id="login">
        <h2>Sign In</h2>
        <label for="logUser">Username</label>
        <input id="logUser" placeholder="Your username" />
        <label for="logPass">Password</label>
        <input id="logPass" type="password" placeholder="Your password" />
        <button onclick="loginUser()">Login</button>
        <div class="msg" id="logMsg"></div>
      </div>
      <div class="card" id="redeem">
        <h2>Redeem Coupon</h2>
        <label for="couponCode">Coupon Code</label>
        <input id="couponCode" placeholder="Enter coupon code" value="WELCOME100" />
        <button onclick="redeemCoupon()">Apply Coupon</button>
        <div class="msg" id="redMsg"></div>
      </div>
      <div class="card" id="account">
        <h2>Account Overview</h2>
        <button onclick="loadMe()">Refresh Account</button>
        <div class="msg" id="meMsg"></div>
      </div>
    </div>
  </div>
<script>
let token = '';
async function api(path, method, body) {
  const res = await fetch(path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: 'Bearer ' + token } : {})
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, data };
}
function show(id, obj) { document.getElementById(id).textContent = JSON.stringify(obj, null, 2); }
async function registerUser() {
  const username = document.getElementById('regUser').value;
  const password = document.getElementById('regPass').value;
  show('regMsg', await api('/register', 'POST', { username, password }));
}
async function loginUser() {
  const username = document.getElementById('logUser').value;
  const password = document.getElementById('logPass').value;
  const result = await api('/login', 'POST', { username, password });
  if (result.ok && result.data.token) token = result.data.token;
  show('logMsg', result);
}
async function redeemCoupon() {
  const code = document.getElementById('couponCode').value;
  show('redMsg', await api('/redeem', 'POST', { code }));
}
async function loadMe() { show('meMsg', await api('/me', 'GET')); }
</script>
</body>
</html>`);
});

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });
  await db.read();
  if (db.data.users.find((u) => u.username === username)) {
    return res.status(400).json({ error: 'username exists' });
  }
  const user = { id: nanoid(), username, password, balance: 0 };
  db.data.users.push(user);
  await db.write();
  res.json({ ok: true, userId: user.id });
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  await db.read();
  const user = db.data.users.find((u) => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: 'invalid creds' });
  const token = nanoid();
  db.data.sessions.push({ token, userId: user.id });
  await db.write();
  res.json({ token });
});

app.get('/me', auth, async (req, res) => {
  await db.read();
  const fresh = db.data.users.find((u) => u.id === req.user.id);
  const out = { username: fresh.username, balance: fresh.balance };
  if (fresh.balance >= 200) out.flag = FLAG;
  res.json(out);
});

app.post('/redeem', auth, async (req, res) => {
  const { code } = req.body;
  if (!code) return res.status(400).json({ error: 'coupon code required' });

  await db.read();
  const coupon = db.data.coupons.find((c) => c.code === code);
  const user = db.data.users.find((u) => u.id === req.user.id);

  if (!coupon) return res.status(404).json({ error: 'coupon not found' });
  if (coupon.used) return res.status(400).json({ error: 'coupon already used' });

  await sleep(250);

  user.balance += coupon.value;
  coupon.used = true;
  coupon.usedBy = user.username;
  await db.write();

  res.json({ ok: true, newBalance: user.balance });
});

app.listen(PORT, () => {
  console.log(`Listening on ${PORT}`);
});
