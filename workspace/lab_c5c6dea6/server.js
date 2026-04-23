const express = require('express');
const bodyParser = require('body-parser');
const path = require('path');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());

const snippets = [];

function mergeDeep(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
      if (!target[key] || typeof target[key] !== 'object') {
        target[key] = {};
      }
      mergeDeep(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.get('/', (req, res) => {
  res.render('index', { snippets });
});

app.post('/create', (req, res) => {
  const title = req.body.title || 'Untitled';
  const content = req.body.content || '';
  const rawMeta = req.body.meta || '{}';

  let parsedMeta = {};
  try {
    parsedMeta = JSON.parse(rawMeta);
  } catch (e) {
    parsedMeta = { note: 'invalid json ignored' };
  }

  const baseMeta = { public: true, theme: 'dark' };
  // EXPLOIT_NOTES: Submit metadata JSON with __proto__ properties (e.g. {"__proto__":{"client":true,"escapeFunction":"..."}}) to pollute Object.prototype. Then visit /preview/:id so EJS render options inherit polluted fields and execute attacker-controlled code, allowing retrieval of process.env.FLAG.
  // VULNERABLE: prototype_pollution
  const finalMeta = mergeDeep(baseMeta, parsedMeta);

  snippets.push({
    id: snippets.length,
    title,
    content,
    meta: finalMeta
  });

  res.redirect('/');
});

app.get('/preview/:id', (req, res) => {
  const id = Number(req.params.id);
  const snippet = snippets.find(s => s.id === id);

  if (!snippet) {
    return res.status(404).send(`
      <html><body style="background:#1a1a2e;color:#fff;font-family:Arial;display:flex;justify-content:center;align-items:center;height:100vh;">
      <div style="background:#16213e;padding:24px;border-radius:10px;">Snippet not found</div>
      </body></html>
    `);
  }

  const renderData = { snippet };
  const renderOpts = {};
  res.render('preview', renderData, renderOpts);
});

const PORT = 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`SnippetBox running on http://0.0.0.0:${PORT}`);
});
