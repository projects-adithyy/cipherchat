// All cryptography uses the browser's built-in Web Crypto API.
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32: no I, L, O, U
const enc = new TextEncoder();
const dec = new TextDecoder();

const hex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
const toB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

export const formatCode = raw => raw.match(/.{1,4}/g).join('-');

/** 20 random characters = 100 bits of entropy. */
export function generateCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  return formatCode(Array.from(bytes, b => ALPHABET[b & 31]).join(''));
}

/** Accepts sloppy input (spaces, lowercase, O for 0). Returns null if invalid. */
export function normalizeCode(input) {
  const raw = input.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return raw.length === 20 && [...raw].every(c => ALPHABET.includes(c)) ? formatCode(raw) : null;
}

/**
 * One code yields three independent values via HKDF:
 *   id    - names the session on the server
 *   token - proves membership to the server
 *   key   - encrypts messages; never leaves this device
 */
export async function deriveSession(code) {
  const base = await crypto.subtle.importKey('raw', enc.encode(code.replace(/-/g, '')), 'HKDF', false, ['deriveBits', 'deriveKey']);
  const params = label => ({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode('cipher/v1'), info: enc.encode(label) });
  const [id, token, key] = await Promise.all([
    crypto.subtle.deriveBits(params('room-id'), base, 128),
    crypto.subtle.deriveBits(params('auth-token'), base, 256),
    crypto.subtle.deriveKey(params('message-key'), base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
  ]);
  return { code, id: hex(id), token: hex(token), key };
}

/** AES-256-GCM with a fresh IV; the session id is bound in as authenticated data. */
export async function seal(session, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  // Pad to 256-byte blocks so ciphertext length reveals less about message length.
  const json = enc.encode(JSON.stringify(payload));
  const padded = new Uint8Array(Math.ceil((json.length + 1) / 256) * 256).fill(32);
  padded.set(json);
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(session.id) }, session.key, padded);
  return { iv: toB64(iv), data: toB64(data) };
}

/** Throws if the message was altered or belongs to another session. */
export async function open(session, { iv, data }) {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(iv), additionalData: enc.encode(session.id) }, session.key, fromB64(data));
  return JSON.parse(dec.decode(plain));
}
