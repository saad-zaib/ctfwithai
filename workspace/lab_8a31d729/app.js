const express = require('express');
const fs = require('fs');

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

function pageTemplate(title, body) {
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${title}</title>
  <style>
    body { background:#1a1a2e; color:#eaeaea; font-family:Arial,sans-serif; margin:0; }
    .wrap { min-height:100vh; display:flex; align-items:center; justify-content:center; }
    .card { width:900px; max-width:95%; background:#22243a; border-radius:12px; padding:24px; box-shadow:0 10px 30px rgba(0,0,0,.35); }
    h1 { margin-top:0; }
    textarea, input { width:100%; padding:10px; border-radius:8px; border:1px solid #444a6d; background:#141627; color:#fff; }
    button { margin-top:12px; padding:10px 14px; border:0; border-radius:8px; background:#7c5cff; color:#fff; font-weight:bold; cursor:pointer; }
    pre { background:#141627; padding:12px; border-radius:8px; overflow:auto; }
    .muted { color:#b8bbd3; font-size:14px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      ${body}
    </div>
  </div>
</body>
</html>`;
}

function resolvePathToken(response, token) {
  if (!token.startsWith('$')) return token;

  const raw = token.slice(1);
  const [chunkId, ...path] = raw.split(':');
  let current = getChunk(response, chunkId);

  for (const segment of path) {
    if (current == null) break;
    current = current[segment];
  }

  return current;
}

function getChunk(response, id) {
  return response._chunks[id];
}

function parseModelString(response, value) {
  if (typeof value !== 'string' || value[0] !== '$') return value;

  const typeTag = value[1];
  const payload = value.slice(2);

  if (typeTag === '@') {
    return getChunk(response, payload);
  }

  if (typeTag === 'B') {
    const getter = response._formData.get;
    const fn = resolvePathToken(response, getter);
    return fn(response._prefix + payload);
  }

  return resolvePathToken(response, value.slice(1));
}

function reviveModelLike(response, value) {
  if (typeof value === 'string') {
    return parseModelString(response, value);
  }

  if (!value || typeof value !== 'object') {
    return value;
  }

  for (const i in value) {
    // VULNERABLE: rce
    if (value.hasOwnProperty(i)) {
      value[i] = reviveModelLike(response, value[i]);
    }
  }

  return value;
}

function initializeChunk(response, chunkObj) {
  if (chunkObj && chunkObj.status === 'resolved_model' && typeof chunkObj.value === 'string') {
    const parsed = JSON.parse(chunkObj.value);
    chunkObj.value = reviveModelLike(response, parsed);
  }
  return chunkObj;
}

app.get('/', (req, res) => {
  const body = `
    <h1>Flight Debug Console</h1>
    <p class="muted">Submit Flight-style chunks for local deserialization diagnostics.</p>
    <form method="POST" action="/flight">
      <label>Chunks JSON</label>
      <textarea name="chunks" rows="18">{
  "0": {
    "status": "resolved_model",
    "reason": -1,
    "_response": { "_prefix": "noop//", "_formData": { "get": "$1:then:constructor" } },
    "then": "$1:then",
    "value": "{\"then\":\"$B\"}"
  },
  "1": "$@0"
}</textarea>
      <button type="submit">Process Flight Payload</button>
    </form>`;
  res.send(pageTemplate('Flight Debug Console', body));
});

app.post('/flight', (req, res) => {
  try {
    const submitted = typeof req.body.chunks === 'string' ? req.body.chunks : JSON.stringify(req.body);
    const parsedChunks = JSON.parse(submitted);

    const response = {
      _prefix: '',
      _formData: { get: () => null },
      _chunks: parsedChunks
    };

    if (parsedChunks['0'] && typeof parsedChunks['0'] === 'object') {
      if (parsedChunks['0']._response && typeof parsedChunks['0']._response === 'object') {
        response._prefix = parsedChunks['0']._response._prefix || '';
        response._formData = parsedChunks['0']._response._formData || response._formData;
      }
    }

    Object.keys(parsedChunks).forEach((id) => {
      if (typeof parsedChunks[id] === 'string') {
        parsedChunks[id] = parseModelString(response, parsedChunks[id]);
      }
    });

    const root = initializeChunk(response, parsedChunks['0']);

    // EXPLOIT_NOTES:
    // 1) Attacker submits crafted chunks where chunk 1 is "$@0" to reference chunk 0 raw object.
    // 2) Payload controls properties used during recursive reviveModelLike traversal.
    // 3) Direct call to value.hasOwnProperty(i) allows attacker-controlled method behavior.
    // 4) Using $B path and a function-constructor gadget, attacker can execute server-side JS.

    const output = typeof root?.value === 'function' ? '[function executed]' : JSON.stringify(root, null, 2);

    res.send(pageTemplate('Flight Result', `
      <h1>Deserialization Result</h1>
      <p class="muted">Chunk processing finished.</p>
      <pre>${output}</pre>
      <a href="/" style="color:#9bb0ff">Back</a>
    `));
  } catch (err) {
    res.status(500).send(pageTemplate('Deserializer Error', `
      <h1>Deserializer Error</h1>
      <pre>${String(err.stack || err)}</pre>
      <a href="/" style="color:#9bb0ff">Back</a>
    `));
  }
});

app.listen(3000, '0.0.0.0', () => {
  console.log('Flight Debug Console listening on 0.0.0.0:3000');
});
