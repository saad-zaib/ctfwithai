const express = require('express');
const path = require('path');

const app = express();
const PORT = 3000;

const userPreferences = {};

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

function deepMerge(target, source) {
  for (const key in source) {
    const value = source[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      if (!target[key] || typeof target[key] !== 'object') {
        target[key] = {};
      }
      deepMerge(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

app.get('/', (req, res) => {
  res.render('index', {
    title: 'Team Notes Portal',
    status: 'Save display preferences and preview your note card.'
  });
});

app.post('/api/preferences', (req, res) => {
  const incoming = req.body || {};

  // EXPLOIT_NOTES: Send JSON with a __proto__ object (e.g. {"__proto__":{"client":true,"escapeFunction":"...","name":"..."}})
  // to pollute Object.prototype through this unsafe recursive merge. Then visit /preview to trigger EJS rendering
  // with polluted inherited options, leading to server-side code execution and flag disclosure.
  // VULNERABLE: prototype_pollution
  deepMerge(userPreferences, incoming);

  res.render('index', {
    title: 'Team Notes Portal',
    status: 'Preferences saved. Open note preview below.'
  });
});

app.post('/preview', (req, res) => {
  const noteTitle = req.body.noteTitle || 'Untitled Note';
  const noteBody = req.body.noteBody || 'No content provided.';

  const locals = {
    pageTitle: 'Preview',
    noteTitle,
    noteBody,
    theme: userPreferences.theme || 'midnight'
  };

  res.render('preview', locals);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Team Notes Portal listening on http://0.0.0.0:${PORT}`);
});
