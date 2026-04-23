const express = require('express');
const path = require('path');
const { exec } = require('child_process');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const snippets = [
  { id: 1, title: 'Welcome', body: 'Store quick snippets and preview them safely.' }
];

const appConfig = {
  theme: 'dark',
  preview: {
    engine: 'text',
    command: 'echo'
  }
};

// EXPLOIT_NOTES: Submit JSON like {"__proto__":{"engine":"shell","command":"printenv FLAG"}} to /settings.
// This pollutes Object.prototype because deepMerge recursively writes attacker-controlled keys.
// Then /preview uses inherited properties from a plain object and executes command via exec, disclosing the flag.
function deepMerge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
      if (!target[key] || typeof target[key] !== 'object') {
        target[key] = {};
      }
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key]; // VULNERABLE: prototype_pollution
    }
  }
  return target;
}

function pageStyle() {
  return `
    <style>
      body{margin:0;font-family:Arial,Helvetica,sans-serif;background:#1a1a2e;color:#eee;min-height:100vh;display:flex;align-items:center;justify-content:center}
      .card{background:#16213e;padding:28px;border-radius:12px;box-shadow:0 8px 24px rgba(0,0,0,.35);width:92%;max-width:820px}
      h1,h2{margin-top:0;color:#e94560}
      a{color:#80ed99;text-decoration:none}
      nav{display:flex;gap:14px;margin-bottom:18px;flex-wrap:wrap}
      input,textarea,button{width:100%;padding:10px;margin:8px 0;border-radius:8px;border:1px solid #2f3b63;background:#0f3460;color:#fff}
      button{background:#e94560;border:none;cursor:pointer;font-weight:700}
      .snippet{padding:10px;border:1px solid #2f3b63;border-radius:8px;margin:10px 0;background:#0f2547}
      pre{white-space:pre-wrap;word-wrap:break-word;background:#0b1b33;padding:12px;border-radius:8px}
      .muted{color:#b8c1ec;font-size:14px}
    </style>
  `;
}

app.get('/', (req, res) => {
  res.render('index', { snippets, style: pageStyle() });
});

app.get('/new', (req, res) => {
  res.render('new', { style: pageStyle() });
});

app.post('/new', (req, res) => {
  const title = req.body.title || 'Untitled';
  const body = req.body.body || '';
  snippets.push({ id: snippets.length + 1, title, body });
  res.redirect('/');
});

app.get('/settings', (req, res) => {
  res.render('settings', { style: pageStyle(), message: '' });
});

app.post('/settings', (req, res) => {
  let parsed = {};
  try {
    parsed = JSON.parse(req.body.config || '{}');
  } catch (e) {
    return res.render('settings', { style: pageStyle(), message: 'Invalid JSON provided.' });
  }

  deepMerge(appConfig, parsed);
  res.render('settings', { style: pageStyle(), message: 'Settings updated.' });
});

app.get('/preview', (req, res) => {
  res.render('preview', { style: pageStyle(), output: '', input: '' });
});

app.post('/preview', (req, res) => {
  const input = req.body.input || '';
  const opts = {};
  opts.engine = appConfig.preview.engine;
  opts.command = appConfig.preview.command;

  if (opts.engine === 'shell') {
    const cmd = `${opts.command} ${input}`;
    exec(cmd, { timeout: 2500 }, (err, stdout, stderr) => {
      const output = err ? String(stderr || err.message) : String(stdout || stderr);
      res.render('preview', { style: pageStyle(), output, input });
    });
  } else {
    res.render('preview', { style: pageStyle(), output: `Rendered as plain text:\n${input}`, input });
  }
});

app.listen(3000, '0.0.0.0', () => {
  console.log('SnippetBox running on 0.0.0.0:3000');
});
