const express = require('express');
const app = express();
app.use(express.json({ limit: '1mb' }));

const FLAG = 'CTF{RCE_9270D7F8}';

function makeChunk(obj) {
  obj.then = function(resolve, reject) {
    if (this.status === 'resolved_model') {
      initializeModelChunk(this);
      if (resolve) resolve(this.value);
    }
  };
  return obj;
}

function parseRef(path, chunks) {
  if (typeof path !== 'string' || !path.startsWith('$')) return path;

  if (path.startsWith('$@')) {
    const id = path.slice(2);
    return chunks[id];
  }

  if (path === '$B') {
    return { __blob__: true };
  }

  const parts = path.slice(1).split(':');
  let cur = chunks[parts[0]];
  for (let i = 1; i < parts.length; i++) {
    if (cur == null) return cur;
    cur = cur[parts[i]];
  }
  return cur;
}

function reviveModel(value, chunks) {
  if (typeof value === 'string' && value.startsWith('$')) {
    return parseRef(value, chunks);
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      value[i] = reviveModel(value[i], chunks);
    }
    return value;
  }

  if (value && typeof value === 'object') {
    for (const i in value) {
      if (value.hasOwnProperty(i)) {
        value[i] = reviveModel(value[i], chunks);
      }
    }
    return value;
  }

  return value;
}

function initializeModelChunk(chunk) {
  const rawModel = JSON.parse(chunk.value);
  const revived = reviveModel(rawModel, global.__chunks);
  if (revived && revived.then && revived.then.__blob__) {
    const response = chunk._response;
    const fnFactory = response._formData.get;
    const code = response._prefix + '0';
    return fnFactory(code)();
  }
  return revived;
}

app.post('/rsc/action', async (req, res) => {
  try {
    if (!req.headers['next-action']) {
      return res.status(400).json({ error: 'missing Next-Action header' });
    }

    const userChunks = req.body;
    const chunks = {};

    for (const id of Object.keys(userChunks)) {
      const c = userChunks[id];
      if (c && typeof c === 'object' && !Array.isArray(c)) {
        chunks[id] = makeChunk(c);
      } else {
        chunks[id] = c;
      }
    }

    global.__chunks = chunks;

    const entry = chunks['0'];
    if (entry && typeof entry.then === 'function') {
      await entry;
    }

    res.json({ ok: true, message: 'action processed' });
  } catch (e) {
    res.status(500).json({ error: e.message, stack: e.stack });
  }
});

app.get('/', (req, res) => {
  res.type('text').send('Mock RSC endpoint at POST /rsc/action');
});

app.get('/healthz', (req, res) => {
  res.status(200).json({ status: 'up', service: 'node-rsc-lab', port: 3005 });
});

app.listen(3005, '0.0.0.0', () => {
  global.FLAG = FLAG;
  console.log('listening on 0.0.0.0:3005');
});
