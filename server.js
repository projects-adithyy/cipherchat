'use strict';
// Cipher: a relay that stores and forwards ciphertext. It never sees session codes or keys.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT ?? 3000);
const HOST = process.env.HOST || '127.0.0.1';
const DATA = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));

const MAX_BODY = 16 * 1024;
const MAX_MESSAGES = 1000;   // per session, oldest are dropped
const MAX_ROOMS = 5000;
const MAX_STREAMS = 50;      // live connections per session

fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });

const rooms = new Map();     // id -> { hash, messages, seq, clients }
let roomCount = fs.readdirSync(DATA).filter(f => f.endsWith('.jsonl')).length;

const ID = /^[a-f0-9]{32}$/;
const TOKEN = /^[a-f0-9]{64}$/;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const sha = s => crypto.createHash('sha256').update(s).digest();
const fileFor = id => path.join(DATA, `${id}.jsonl`);

// File layout: first line is the header, every following line is one message.
function serialize(room) {
  return [{ hash: room.hash.toString('hex') }, ...room.messages]
    .map(o => JSON.stringify(o) + '\n').join('');
}

function rewrite(id, room) {
  const tmp = fileFor(id) + '.tmp';
  fs.writeFileSync(tmp, serialize(room), { mode: 0o600 });
  fs.renameSync(tmp, fileFor(id));
  room.lines = room.messages.length;
}

function loadRoom(id) {
  if (rooms.has(id)) return rooms.get(id);
  let text;
  try { text = fs.readFileSync(fileFor(id), 'utf8'); }
  catch (e) { if (e.code === 'ENOENT') return null; throw e; }

  const parsed = text.split('\n').filter(Boolean).map(line => {
    try { return JSON.parse(line); } catch { return null; }
  });
  const [header, ...rest] = parsed;
  if (!header?.hash) return null;
  const messages = rest.filter(Boolean).slice(-MAX_MESSAGES);
  const room = {
    hash: Buffer.from(header.hash, 'hex'),
    messages,
    seq: messages.at(-1)?.seq ?? 0,
    lines: messages.length,
    clients: new Set(),
  };
  // Repair a torn write so the next append starts on a clean line.
  if (!text.endsWith('\n') || parsed.includes(null)) rewrite(id, room);
  rooms.set(id, room);
  return room;
}

// Simple fixed-window rate limit per client address.
const hits = new Map();
function limited(req, kind, max) {
  const key = `${kind}:${req.socket.remoteAddress}`;
  const now = Date.now();
  let h = hits.get(key);
  if (!h || now > h.reset) hits.set(key, h = { n: 0, reset: now + 60_000 });
  return ++h.n > max;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, h] of hits) if (now > h.reset) hits.delete(k);
}, 60_000).unref();

const SECURITY = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

function send(res, status, body) {
  res.writeHead(status, { ...SECURITY, 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size <= MAX_BODY) chunks.push(c);
    });
    req.on('end', () => {
      if (size > MAX_BODY) return reject(Object.assign(new Error('Message too large'), { status: 413 }));
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(Object.assign(new Error('Invalid JSON'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

// Returns the room only if the bearer token matches. Unknown id and bad token look identical.
function authorize(req, id) {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  if (!ID.test(id) || !TOKEN.test(token)) return null;
  const room = loadRoom(id);
  return room && crypto.timingSafeEqual(room.hash, sha(token)) ? room : null;
}

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/crypto.js': ['crypto.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
};

const event = m => `data: ${JSON.stringify(m)}\n\n`;

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && Object.hasOwn(STATIC, url.pathname)) {
    const [file, type] = STATIC[url.pathname];
    res.writeHead(200, { ...SECURITY, 'Content-Type': type });
    return res.end(fs.readFileSync(path.join(__dirname, 'public', file)));
  }

  if (req.method === 'POST' && url.pathname === '/api/rooms') {
    if (limited(req, 'create', 10)) return send(res, 429, { error: 'Too many requests. Try again in a minute.' });
    const body = await readJson(req);
    const { id, token } = body ?? {};
    if (!ID.test(id) || !TOKEN.test(token)) return send(res, 400, { error: 'Invalid session' });
    if (roomCount >= MAX_ROOMS) return send(res, 503, { error: 'Server is full' });
    const room = { hash: sha(token), messages: [], seq: 0, lines: 0, clients: new Set() };
    try { fs.writeFileSync(fileFor(id), serialize(room), { flag: 'wx', mode: 0o600 }); }
    catch (e) { if (e.code === 'EEXIST') return send(res, 409, { error: 'Session already exists' }); throw e; }
    rooms.set(id, room);
    roomCount++;
    return send(res, 201, { ok: true });
  }

  const match = url.pathname.match(/^\/api\/rooms\/([a-f0-9]{32})\/(stream|messages)$/);
  if (!match) return send(res, 404, { error: 'Not found' });
  const [, id, action] = match;
  if (limited(req, action, action === 'stream' ? 60 : 120)) {
    return send(res, 429, { error: 'Too many requests. Try again in a minute.' });
  }

  if (req.method === 'GET' && action === 'stream') {
    const room = authorize(req, id);
    if (!room) return send(res, 404, { error: 'Session not found' });
    if (room.clients.size >= MAX_STREAMS) return send(res, 429, { error: 'Session is full' });
    const after = Number(url.searchParams.get('after')) || 0;
    res.writeHead(200, { ...SECURITY, 'Content-Type': 'text/event-stream', 'X-Accel-Buffering': 'no' });
    for (const m of room.messages) if (m.seq > after) res.write(event(m));
    res.write('event: ready\ndata: {}\n\n');
    room.clients.add(res);
    const beat = setInterval(() => res.write(': ping\n\n'), 25_000);
    res.on('close', () => { clearInterval(beat); room.clients.delete(res); });
    return;
  }

  if (req.method === 'POST' && action === 'messages') {
    const room = authorize(req, id);
    if (!room) return send(res, 404, { error: 'Session not found' });
    const body = await readJson(req);
    const { iv, data } = body ?? {};
    if (typeof iv !== 'string' || typeof data !== 'string' || iv.length !== 16 || !B64.test(iv) || !B64.test(data)) {
      return send(res, 400, { error: 'Invalid message' });
    }
    const message = { seq: room.seq + 1, ts: Date.now(), iv, data };
    fs.appendFileSync(fileFor(id), JSON.stringify(message) + '\n');
    room.seq = message.seq;
    room.messages.push(message);
    if (room.messages.length > MAX_MESSAGES) room.messages.shift();
    if (++room.lines > MAX_MESSAGES * 2) rewrite(id, room);
    for (const client of room.clients) client.write(event(message));
    return send(res, 201, { seq: message.seq });
  }

  return send(res, 405, { error: 'Method not allowed' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(err => {
    if (!err.status) console.error(err);
    if (!res.headersSent) send(res, err.status || 500, { error: err.status ? err.message : 'Server error' });
    else res.end();
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Cipher is running at http://${HOST === '127.0.0.1' ? 'localhost' : HOST}:${server.address().port}`);
});
