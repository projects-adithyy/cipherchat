import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
// Load the browser module as ESM without adding build config.
const source = fs.readFileSync(path.join(root, 'public/crypto.js'), 'utf8');
const c = await import('data:text/javascript,' + encodeURIComponent(source));

function start(dir) {
  const child = spawn(process.execPath, [path.join(root, 'server.js')], { env: { ...process.env, PORT: '0', DATA_DIR: dir } });
  return new Promise((resolve, reject) => {
    child.once('error', reject);
    child.stdout.once('data', d => resolve({ child, url: String(d).match(/http:\S+/)[0] }));
  });
}
const stop = child => new Promise(r => { child.once('exit', r); child.kill(); });

async function history(url, s) {
  const ctl = new AbortController();
  const res = await fetch(`${url}/api/rooms/${s.id}/stream`, { headers: { Authorization: `Bearer ${s.token}` }, signal: ctl.signal });
  assert.equal(res.status, 200);
  let text = '';
  for await (const chunk of res.body) {
    text += Buffer.from(chunk);
    if (text.includes('event: ready')) break;
  }
  ctl.abort();
  return text.split('\n\n').filter(b => b.startsWith('data: ')).map(b => JSON.parse(b.slice(6)));
}

test('codes normalize and encryption detects tampering', async () => {
  const code = c.generateCode();
  assert.equal(c.normalizeCode(code.toLowerCase().replaceAll('-', ' ')), code);
  assert.equal(c.normalizeCode('short'), null);
  const a = await c.deriveSession(code);
  const b = await c.deriveSession(c.generateCode());
  const box = await c.seal(a, { text: 'hello 👋' });
  assert.equal((await c.open(a, box)).text, 'hello 👋');
  await assert.rejects(c.open(b, box));
  const flipped = (box.data[0] === 'A' ? 'B' : 'A') + box.data.slice(1);
  await assert.rejects(c.open(a, { ...box, data: flipped }));
});

test('server enforces access, stores only ciphertext, and survives restart', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cipher-'));
  let srv = await start(dir);
  t.after(async () => { await stop(srv.child); fs.rmSync(dir, { recursive: true, force: true }); });

  const s = await c.deriveSession(c.generateCode());
  const post = (p, body, token) => fetch(srv.url + p, { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body), headers: token ? { Authorization: `Bearer ${token}` } : {} });
  const messages = `/api/rooms/${s.id}/messages`;

  assert.equal((await post('/api/rooms', { id: s.id, token: s.token })).status, 201);
  assert.equal((await post('/api/rooms', { id: s.id, token: s.token })).status, 409);
  assert.equal((await post('/api/rooms', 'null')).status, 400);
  assert.equal((await post(messages, await c.seal(s, { text: 'x' }), '0'.repeat(64))).status, 404);
  assert.equal((await post(messages, { iv: 1 }, s.token)).status, 400);
  assert.equal((await post(messages, 'a'.repeat(20000), s.token)).status, 413);
  assert.equal((await post(messages, await c.seal(s, { text: 'top secret phrase' }), s.token)).status, 201);

  const disk = fs.readFileSync(path.join(dir, `${s.id}.jsonl`), 'utf8');
  for (const secret of ['top secret phrase', s.token, s.code]) assert.ok(!disk.includes(secret));

  await stop(srv.child);
  fs.appendFileSync(path.join(dir, `${s.id}.jsonl`), '{"torn');
  srv = await start(dir);
  const saved = await history(srv.url, s);
  assert.equal(saved.length, 1);
  assert.equal((await c.open(s, saved[0])).text, 'top secret phrase');
  assert.equal((await post(messages, await c.seal(s, { text: 'after' }), s.token)).status, 201);
  assert.equal((await history(srv.url, s)).length, 2);
});
