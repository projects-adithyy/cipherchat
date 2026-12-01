import { generateCode, normalizeCode, deriveSession, seal, open } from './crypto.js';

const $ = id => document.getElementById(id);
const STORE = 'cipher.session';

let session = null;   // { code, id, token, key, name }
let abort = null;     // cancels the live stream
let lastSeq = 0;
let lastRow = null;   // { sender, ts } for grouping bubbles
const seen = new Set();

// Storage can throw in private windows, so every access is guarded.
const storage = {
  get() { try { return JSON.parse(localStorage.getItem(STORE)); } catch { return null; } },
  set(v) { try { localStorage.setItem(STORE, JSON.stringify(v)); } catch {} },
  clear() { try { localStorage.removeItem(STORE); } catch {} },
};

const randomId = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), b => b.toString(16).padStart(2, '0')).join('');

async function api(path, { token, body, ...opts } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, { ...opts, headers, body: body && JSON.stringify(body) });
  if (!res.ok) {
    const info = await res.json().catch(() => ({}));
    throw Object.assign(new Error(info.error || 'Request failed'), { status: res.status });
  }
  return res;
}

/* ---------- Lobby ---------- */

function showLobby(error = '') {
  abort?.abort();
  session = null;
  $('chat').hidden = true;
  $('lobby').hidden = false;
  $('error').textContent = error;
  $('messages').replaceChildren();
  $('text').value = '';
}

async function start(makeSession) {
  const name = $('name').value.trim();
  if (!name) { $('error').textContent = 'Enter your name first.'; $('name').focus(); return; }
  $('error').textContent = '';
  const buttons = [$('create'), $('join')];
  buttons.forEach(b => b.disabled = true);
  try {
    await enter({ ...await makeSession(), name }, $('remember').checked);
  } catch (e) {
    $('error').textContent = e instanceof TypeError ? 'Cannot reach the server.' : e.message;
  } finally {
    buttons.forEach(b => b.disabled = false);
  }
}

$('create').addEventListener('click', () => start(async () => {
  const s = await deriveSession(generateCode());
  await api('/api/rooms', { method: 'POST', body: { id: s.id, token: s.token } });
  return s;
}));

$('join-form').addEventListener('submit', e => {
  e.preventDefault();
  start(async () => {
    const code = normalizeCode($('code').value);
    if (!code) throw new Error('A session code has 20 letters and numbers.');
    return deriveSession(code);
  });
});

/* ---------- Chat ---------- */

// Opens the stream first, so a wrong code is reported before the screen changes.
async function connect(s, signal) {
  return api(`/api/rooms/${s.id}/stream?after=${lastSeq}`, { token: s.token, signal });
}

async function enter(next, remember) {
  abort?.abort();
  const controller = new AbortController();
  lastSeq = 0; lastRow = null; seen.clear();
  const res = await connect(next, controller.signal);
  abort = controller;
  session = next;
  if (remember) storage.set({ code: next.code, name: next.name });
  else storage.clear();

  $('messages').replaceChildren();
  $('empty').hidden = false;
  $('lobby').hidden = true;
  $('chat').hidden = false;
  $('code').value = '';
  $('code-value').textContent = next.code;
  $('text').focus();
  listen(next, res, controller.signal);
}

function setStatus(online) {
  $('status').textContent = online ? 'End-to-end encrypted' : 'Reconnecting…';
  $('status').classList.toggle('offline', !online);
}

// Reads server-sent events and reconnects with backoff, resuming after the last message.
async function listen(s, res, signal) {
  let delay = 1000;
  while (!signal.aborted) {
    try {
      res ??= await connect(s, signal);
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += value;
        const blocks = buffer.split('\n\n');
        buffer = blocks.pop();
        for (const block of blocks) {
          if (block.startsWith('event: ready')) { setStatus(true); delay = 1000; }
          else if (block.startsWith('data: ')) await receive(s, JSON.parse(block.slice(6)), signal);
        }
      }
    } catch (e) {
      if (signal.aborted) return;
      if (e.status === 404) { storage.clear(); return showLobby('This session no longer exists.'); }
    }
    if (signal.aborted) return;
    res = null;
    setStatus(false);
    await new Promise(r => setTimeout(r, delay));
    delay = Math.min(delay * 2, 15000);
  }
}

async function receive(s, message, signal) {
  let payload = null;
  try { payload = await open(s, message); } catch {}
  if (signal.aborted) return;
  lastSeq = Math.max(lastSeq, message.seq);
  if (payload) {
    if (seen.has(payload.id)) return; // ignore replayed copies
    seen.add(payload.id);
  }
  render(payload, message.ts);
}

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text; // never innerHTML: messages are untrusted
  return node;
};

function render(payload, ts) {
  const list = $('messages');
  const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  $('empty').hidden = true;

  const date = new Date(ts);
  if (!lastRow || ts - lastRow.ts > 15 * 60_000) {
    const day = date.toDateString() === new Date().toDateString() ? 'Today' : date.toLocaleDateString([], { month: 'short', day: 'numeric' });
    list.append(el('li', 'stamp', `${day} ${date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`));
    lastRow = null;
  }

  const mine = payload?.device === deviceId;
  const sender = payload ? payload.device : null;
  const row = el('li', `row${mine ? ' mine' : ''}`);
  if (!mine && payload && lastRow?.sender !== sender) row.append(el('span', 'who', String(payload.name)));
  const bubble = el('div', `bubble${payload ? '' : ' broken'}`, payload ? String(payload.text) : 'This message could not be decrypted.');
  bubble.title = date.toLocaleString();
  row.append(bubble);
  list.append(row);
  lastRow = { sender, ts };
  if (atBottom || mine) list.scrollTop = list.scrollHeight;
}

// A random per-device id tells "my" bubbles apart, even if two people share a name.
const deviceId = (() => {
  try {
    let id = localStorage.getItem('cipher.device');
    if (!id) localStorage.setItem('cipher.device', id = randomId());
    return id;
  } catch { return randomId(); }
})();

const input = $('text');
const grow = () => {
  input.style.height = 'auto';
  input.style.height = `${input.scrollHeight + 2}px`;
  $('send').disabled = !input.value.trim();
};
input.addEventListener('input', grow);
input.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); $('composer').requestSubmit(); }
});

let sending = false;
$('composer').addEventListener('submit', async e => {
  e.preventDefault();
  const text = input.value.trim();
  if (!text || sending || !session) return;
  sending = true;
  const s = session;
  try {
    const body = await seal(s, { id: randomId(), device: deviceId, name: s.name, text });
    await api(`/api/rooms/${s.id}/messages`, { method: 'POST', token: s.token, body });
    if (session === s) { input.value = ''; grow(); $('notice').textContent = ''; }
  } catch (err) {
    $('notice').textContent = `Not sent. ${err instanceof TypeError ? 'Check your connection.' : err.message}`;
  } finally {
    sending = false;
  }
});

/* ---------- Invite and leave ---------- */

$('invite').addEventListener('click', () => $('sheet').showModal());
$('done').addEventListener('click', () => $('sheet').close());

async function copy(button, value) {
  const label = button.textContent;
  try { await navigator.clipboard.writeText(value); button.textContent = 'Copied'; }
  catch { button.textContent = 'Select the code to copy'; }
  setTimeout(() => button.textContent = label, 1600);
}
$('copy-code').addEventListener('click', e => copy(e.target, session.code));
// The code sits after "#", which browsers never send to the server.
$('copy-link').addEventListener('click', e => copy(e.target, `${location.origin}/#${session.code}`));

$('leave').addEventListener('click', () => {
  if (!confirm('Leave this session? You will need the session code to return.')) return;
  storage.clear();
  showLobby();
});

/* ---------- Startup ---------- */

async function boot() {
  if (!window.isSecureContext || !crypto.subtle) {
    $('create').disabled = $('join').disabled = true;
    $('error').textContent = 'Encryption needs a secure connection. Open this page over HTTPS or on localhost.';
    return;
  }
  const saved = storage.get();
  const invited = normalizeCode(location.hash.slice(1));
  if (location.hash) history.replaceState(null, '', location.pathname);
  $('name').value = saved?.name || '';

  if (invited) { $('code').value = invited; $('name').focus(); return; }
  if (saved?.code) {
    try { await enter({ ...await deriveSession(saved.code), name: saved.name }, true); }
    catch (e) {
      if (e.status === 404) storage.clear();
      $('code').value = e.status === 404 ? '' : saved.code;
      $('error').textContent = e.status === 404 ? 'Your saved session no longer exists.' : 'Could not reconnect. Press Join to retry.';
    }
  }
}

window.addEventListener('hashchange', () => {
  const invited = normalizeCode(location.hash.slice(1));
  if (!invited) return;
  history.replaceState(null, '', location.pathname);
  showLobby();
  $('code').value = invited;
});

boot();
