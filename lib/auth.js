// Shared crypto for comms: machine keys (Ed25519), signatures, the allowlist of
// enrolled keys, and the receiver-side checks that reject forged/replayed messages.
// Uses only node:crypto so the relay and shim can both import it without dependencies.
import {
  generateKeyPairSync, createPublicKey, createPrivateKey, sign, verify, createHash, X509Certificate,
} from 'node:crypto';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const MAX_SKEW_MS = 2 * 60_000;      // messages may not claim a time this far in the future
export const MAX_AGE_MS = 24 * 3600_000;    // nor be older than this (also the relay's queue lifetime)
export const KEY_PREFIX = 'comms-ed25519';
export const NAME_RE = /^[A-Za-z0-9_-]{1,32}$/;

export const configDir = () => process.env.COMMS_HOME || join(homedir(), '.config', 'comms');
export const paths = (dir = configDir()) => ({
  dir,
  config: join(dir, 'config.json'),
  machineKey: join(dir, 'machine.key'),
  machinePub: join(dir, 'machine.pub'),
  authorizedKeys: join(dir, 'authorized_keys'),
  relayKey: join(dir, 'relay.key'),
  relayCert: join(dir, 'relay.crt'),
  seenDir: join(dir, 'seen'),
});

export function newKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicB64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
  };
}

export const keyId = (publicB64) =>
  createHash('sha256').update(Buffer.from(publicB64, 'base64')).digest('base64url').slice(0, 16);

export const loadPrivateKey = (pem) => createPrivateKey(pem);
export const publicB64Of = (privKey) => createPublicKey(privKey).export({ type: 'spki', format: 'der' }).toString('base64');

// authorized_keys: one "comms-ed25519 <base64 spki> <label>" per line; # comments allowed.
export function parseAuthorizedKeys(text = '') {
  const keys = new Map();
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const [prefix, b64, ...label] = line.split(/\s+/);
    if (prefix !== KEY_PREFIX || !b64) continue;
    try {
      const key = createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' });
      if (key.asymmetricKeyType !== 'ed25519') continue;
      keys.set(keyId(b64), { key, b64, label: label.join(' ') || '?' });
    } catch { /* skip malformed lines */ }
  }
  return keys;
}

// What gets signed. Fixed-order JSON arrays, so both ends serialise identically.
export const authPayload = ({ nonce, relayFp, key_id, name }) =>
  Buffer.from(JSON.stringify(['comms-auth-v1', nonce, relayFp, key_id, name]));
export const msgPayload = (m) =>
  Buffer.from(JSON.stringify(['comms-msg-v1', m.from, m.key_id, m.to, m.msg_id, m.ts, m.hops, m.reply_to ?? null, m.text]));

export const signB64 = (privKey, buf) => sign(null, buf, privKey).toString('base64');
export function verifyB64(pubKey, buf, sigB64) {
  try { return typeof sigB64 === 'string' && verify(null, buf, pubKey, Buffer.from(sigB64, 'base64')); }
  catch { return false; }
}

export const certFingerprint = (pem) => new X509Certificate(pem).fingerprint256;

// Receiver-side check of a delivered message. The relay is NOT trusted here:
// the signature is checked against this machine's own copy of the enrolled keys.
// `seen` is a Map msg_id -> ts that the caller keeps (and persists) for replay protection.
export function checkIncoming(m, { me, keys, seen, now = Date.now() }) {
  if (!m || typeof m.msg_id !== 'string' || typeof m.text !== 'string') return { ok: false, reason: 'malformed' };
  const k = keys.get(m.key_id);
  if (!k) return { ok: false, reason: 'unknown_key' };
  if (!verifyB64(k.key, msgPayload(m), m.sig)) return { ok: false, reason: 'bad_signature' };
  if (m.to !== me) return { ok: false, reason: 'wrong_recipient' };
  if (typeof m.ts !== 'number' || m.ts > now + MAX_SKEW_MS) return { ok: false, reason: 'from_future' };
  if (now - m.ts > MAX_AGE_MS) return { ok: false, reason: 'too_old' };
  if (seen.has(m.msg_id)) return { ok: false, reason: 'replay' };
  seen.set(m.msg_id, m.ts);
  for (const [id, ts] of seen) if (now - ts > MAX_AGE_MS) seen.delete(id);
  return { ok: true, label: k.label };
}
