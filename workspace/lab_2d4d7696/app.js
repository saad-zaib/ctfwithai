const express = require('express');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const userProfiles = [];

function deepMerge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
      if (!target[key] || typeof target[key] !== 'object') {
        target[key] = {};
      }
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.get('/', (req, res) => {
  res.render('index', { message: '', error: '' });
});

app.post('/profile', (req, res) => {
  const username = req.body.username || 'guest';
  const prefsRaw = req.body.preferences || '{}';

  let prefs = {};
  try {
    prefs = JSON.parse(prefsRaw);
  } catch (e) {
    return res.render('index', { message: '', error: 'Invalid JSON in preferences.' });
  }

  const base = {
    theme: 'neon',
    tagline: 'Write once, preview everywhere',
    layout: {
      compact: false
    }
  };

  // EXPLOIT_NOTES: Submit JSON containing __proto__ keys in the preferences field.
  // This unsafe recursive merge allows prototype pollution. Then visit /preview to trigger
  // EJS rendering with polluted prototype properties, which can be abused for server-side code execution.
  // VULNERABLE: prototype_pollution
  const merged = deepMerge(base, prefs);

  userProfiles.push({ username, settings: merged });

  res.render('index', {
    message: `Profile saved for ${username}. Now open Preview Dashboard.`,
    error: ''
  });
});

app.get('/preview', (req, res, next) => {
  const latest = userProfiles[userProfiles.length - 1] || {
    username: 'guest',
    settings: { theme: 'neon', tagline: 'No profile yet', layout: { compact: false } }
  };

  const renderData = {
    pageTitle: 'SnippetBox Preview',
    profile: latest,
    tips: [
      'Use JSON preferences to customize output.',
      'Theme and layout are optional.',
      'Keep experimenting with render options.'
    ]
  };

  res.render('preview', renderData, (err, html) => {
    if (err) return next(err);
    res.send(html);
  });
});

app.get('/health', (req, res) => {
  res.send(`<!doctype html><html><body style="background:#1a1a2e;color:#fff;font-family:Arial;padding:30px;">OK</body></html>`);
});

app.use((err, req, res, next) => {
  res.status(500).send(`<!doctype html>
  <html>
    <body style="margin:0;background:#1a1a2e;color:#fff;font-family:Arial;display:flex;align-items:center;justify-content:center;min-height:100vh;">
      <div style="background:#16213e;padding:24px;border-radius:12px;width:540px;box-shadow:0 12px 30px rgba(0,0,0,.35);">
        <h2 style="margin-top:0;color:#e94560;">Template rendering error</h2>
        <p style="opacity:.9;">Something went wrong while previewing your snippet.</p>
      </div>
    </body>
  </html>`);
});

if (!fs.existsSync('/flag.txt')) {
  fs.writeFileSync('/flag.txt', process.env.CTF_FLAG || 'CTF{placeholder_flag}');
}

app.listen(PORT, '0.0.0.0', () => {
  console.log(`SnippetBox listening on 0.0.0.0:${PORT}`);
});
