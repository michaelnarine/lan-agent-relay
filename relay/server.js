// comms relay: routes messages between Claude sessions by name, over the LAN only.
// Auth: TLS (self-signed cert, pinned by clients) + Ed25519 challenge-response against
// authorized_keys. Every message must carry a valid signature from the sender's key.
// Delivery is at-least-once: every message is stored in SQLite until its recipient sends
// a `received` receipt, and resent on reconnect. Receivers drop duplicates by msg_id.
import '../lib/env.js';
import { WebSocketServer } from 'ws';
import { createServer } from 'node:https';
import { readFileSync, writeFileSync, chmodSync, watchFile, unwatchFile } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { openStore } from './store.js';
import { serveUi } from './ui.js';
import {
  paths, parseAuthorizedKeys, authPayload, msgPayload, verifyB64, certFingerprint,
  NAME_RE, MAX_AGE_MS, MAX_SKEW_MS,
} from '../lib/auth.js';

const HOP_LIMIT = 4;
const RATE_PER_MIN = 10;
const QUEUE_MAX = 100;
const PING_MS = 15_000;
const DEAD_MS = 45_000;
const AUTH_TIMEOUT_MS = 10_000;
const PURGE_MS = 10 * 60_000;

// Loopback and private (RFC 1918 / ULA / link-local) addresses only.
export function isLanAddress(addr = '') {
  const a = addr.replace(/^::ffff:/, '');
  if (a === '127.0.0.1' || a === '::1') return true;
  if (/^10\./.test(a) || /^192\.168\./.test(a) || /^169\.254\./.test(a)) return true;
  const m = /^172\.(\d+)\./.exec(a);
  if (m && +m[1] >= 16 && +m[1] <= 31) return true;
  return /^f[cd][0-9a-f]{2}:/i.test(a) || /^fe80:/i.test(a);
}

export function startRelay({
  host = '127.0.0.1', port = 8790,
  certFile = paths().relayCert, keyFile = paths().relayKey, keysFile = paths().authorizedKeys,
  dbFile = join(paths().dir, 'relay.db'),
  tokenFile = join(paths().dir, 'admin.token'),
  log = console.log,
} = {}) {
  const certPem = readFileSync(certFile, 'utf8');
  const fingerprint = certFingerprint(certPem);
  let keys = parseAuthorizedKeys(readFileSync(keysFile, 'utf8'));
  const store = openStore(dbFile);

  const sessions = new Map();       // name -> { ws, key_id, machine, cwd, since } (live connections)
  const known = store.loadKnown();  // name -> { key_id, machine, cwd, lastSeen } (persisted)
  const rate = new Map();           // name -> [timestamps]
  const startedAt = Date.now();
  const stats = { delivered: 0, queued: 0, rejected: 0, authFailures: 0 };
  const events = [];                // recent metadata for the status page; never message text
  const event = (kind, detail = {}) => { events.push({ at: Date.now(), kind, ...detail }); if (events.length > 200) events.shift(); };

  const https = createServer({ cert: certPem, key: readFileSync(keyFile) });
  // Local admin token for comms-admin (forget/prune). New on every start, mode 600.
  const adminToken = randomBytes(32).toString('hex');
  writeFileSync(tokenFile, adminToken + '\n', { mode: 0o600 });
  chmodSync(tokenFile, 0o600);
  https.on('request', (req, res) => serveUi(req, res, status, { token: adminToken, forget: adminForget }));
  const wss = new WebSocketServer({ server: https });
  const send = (ws, obj) => ws.readyState === 1 && ws.send(JSON.stringify(obj));

  const listing = () => [...known].map(([name, k]) => ({
    name, machine: k.machine, label: keys.get(k.key_id)?.label ?? '(revoked)', cwd: k.cwd,
    online: sessions.has(name), lastSeen: k.lastSeen,
  }));

  function overRate(name) {
    const now = Date.now();
    const recent = (rate.get(name) || []).filter((t) => now - t < 60_000);
    recent.push(now);
    rate.set(name, recent);
    return recent.length > RATE_PER_MIN;
  }

  function forget(name) { known.delete(name); store.forget(name); }

  // Remove a stale session name (comms-admin forget/prune). Refuses names that are online.
  // Messages waiting for that name are discarded; messages it sent to others are kept.
  function adminForget(name) {
    if (!known.has(name)) return { name, result: 'unknown' };
    if (sessions.has(name)) return { name, result: 'online' };
    const dropped = store.pendingCount(name);
    forget(name);
    log(`forgot ${name} (${dropped} waiting message(s) discarded)`);
    event('forgotten', { name, dropped });
    return { name, result: 'forgotten', dropped };
  }

  // Snapshot for the status page (loopback only). Metadata only, no message text.
  function status() {
    const now = Date.now();
    const list = [...known].map(([name, k]) => {
      const s = sessions.get(name);
      return {
        name, key_id: k.key_id, label: keys.get(k.key_id)?.label ?? '(revoked)', host: k.machine, cwd: k.cwd,
        online: !!s, since: s?.since ?? null, addr: s?.addr ?? null, lastSeen: s ? now : k.lastSeen,
        pending: store.pendingCount(name),
      };
    });
    const machines = [...keys].map(([key_id, k]) => {
      const mine = list.filter((s) => s.key_id === key_id);
      const seen = mine.map((s) => s.lastSeen || 0);
      return {
        label: k.label, key_id, online: mine.filter((s) => s.online).length, sessions: mine.length,
        lastSeen: seen.length ? Math.max(...seen) || null : null,
        addrs: [...new Set(mine.filter((s) => s.addr).map((s) => s.addr))],
        hosts: [...new Set(mine.map((s) => s.host))],
      };
    });
    return {
      now,
      relay: { startedAt, listen: `${host}:${https.address()?.port}`, fingerprint, ...stats, pendingTotal: list.reduce((a, s) => a + s.pending, 0) },
      machines, sessions: list, events: events.slice(-60).reverse(),
    };
  }

  function reloadKeys() {
    try { keys = parseAuthorizedKeys(readFileSync(keysFile, 'utf8')); }
    catch (e) { log(`could not reload ${keysFile}: ${e.message}`); return; }
    for (const [name, s] of sessions) {
      if (!keys.has(s.key_id)) { log(`revoked: ${name} (${s.key_id})`); event('revoked', { name }); s.ws.close(4003, 'key revoked'); }
    }
    for (const [name, k] of known) if (!keys.has(k.key_id)) forget(name);
  }
  watchFile(keysFile, { interval: 1000 }, reloadKeys);
  reloadKeys(); // drop names whose keys were revoked while the relay was down

  const purge = () => { const n = store.purgeOlderThan(Date.now() - MAX_AGE_MS); if (n) log(`purged ${n} expired message(s)`); };
  purge();
  const purgeTimer = setInterval(purge, PURGE_MS);

  wss.on('connection', (ws, req) => {
    const addr = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    if (!isLanAddress(addr)) { log(`refused non-LAN ${addr}`); event('refused_non_lan', { addr }); ws.close(1008, 'lan only'); return; }
    let me = null;
    let pending = null; // { key_id, name, machine, cwd, nonce } between hello and auth
    const fail = (error) => { send(ws, { type: 'error', error }); ws.close(1008, error); };
    const authTimer = setTimeout(() => { if (!me) fail('auth_timeout'); }, AUTH_TIMEOUT_MS);
    ws.alive = Date.now();
    ws.on('pong', () => {
      ws.alive = Date.now();
      if (me && known.has(me)) { known.get(me).lastSeen = ws.alive; store.touch(me, ws.alive); }
    });

    ws.on('message', (raw) => {
      let m;
      try { m = JSON.parse(raw); } catch { return fail('bad_json'); }

      if (!me) {
        if (!pending) {
          if (m.type !== 'hello') return fail('hello_first');
          if (!keys.has(m.key_id)) { log(`unknown key ${m.key_id} from ${addr}`); stats.authFailures++; event('unknown_key', { addr, key_id: String(m.key_id).slice(0, 16) }); return fail('unknown_key'); }
          if (!NAME_RE.test(m.name || '')) return fail('bad_name');
          pending = { key_id: m.key_id, name: m.name, machine: String(m.machine || '?'), cwd: String(m.cwd || '?'), nonce: randomBytes(32).toString('base64') };
          return send(ws, { type: 'challenge', nonce: pending.nonce });
        }
        if (m.type !== 'auth') return fail('auth_expected');
        const k = keys.get(pending.key_id);
        const ok = k && verifyB64(k.key, authPayload({ nonce: pending.nonce, relayFp: fingerprint, key_id: pending.key_id, name: pending.name }), m.sig);
        if (!ok) { log(`bad auth signature for ${pending.name} from ${addr}`); stats.authFailures++; event('bad_signature', { addr, name: pending.name }); return fail('bad_signature'); }
        const live = sessions.get(pending.name);
        if (live && live.key_id !== pending.key_id) return fail('name_taken');
        if (live) {
          // Same machine reconnecting (e.g. after sleep, before we noticed the old socket died):
          // the newest connection wins, and the old one is told it was replaced.
          log(`${pending.name} reconnected from ${addr}; replacing the old connection`);
          event('replaced', { name: pending.name, addr });
          sessions.delete(pending.name);
          live.ws.close(4001, 'replaced by newer connection');
        }
        const prev = known.get(pending.name);
        if (prev && prev.key_id !== pending.key_id) return fail('name_owned_by_other_machine');
        clearTimeout(authTimer);
        me = pending.name;
        const info = { key_id: pending.key_id, machine: pending.machine, cwd: pending.cwd, lastSeen: Date.now() };
        sessions.set(me, { ws, ...info, addr, since: Date.now() });
        known.set(me, info);
        store.saveKnown(me, info);
        log(`+ ${me} (${k.label}, ${pending.machine}) from ${addr}`);
        event('connected', { name: me, machine: k.label, addr });
        send(ws, { type: 'welcome', name: me, label: k.label, sessions: listing() });
        const backlog = store.pendingFor(me).filter((d) => Date.now() - d.ts < MAX_AGE_MS);
        for (const d of backlog) send(ws, { ...d, relay_ts: Date.now(), redelivery: true });
        if (backlog.length) { log(`resent ${backlog.length} pending message(s) to ${me}`); event('resent', { name: me, count: backlog.length }); }
        return;
      }

      if (m.type === 'list') return send(ws, { type: 'sessions', id: m.id, sessions: listing() });

      if (m.type === 'received') {
        // The recipient confirms it has the message (accepted or deliberately dropped).
        if (typeof m.msg_id === 'string') store.confirm(m.msg_id, me);
        return;
      }

      if (m.type === 'send') {
        const relay_ts = Date.now();
        const ack = (status) => {
          if (status === 'delivered') stats.delivered++; else if (status === 'queued') stats.queued++; else stats.rejected++;
          event(status, { from: me, to: typeof m.to === 'string' ? m.to.slice(0, 32) : '?', hops: Number(m.hops) || 0 });
          return send(ws, { type: 'ack', msg_id: m.msg_id, status, relay_ts });
        };
        const s = sessions.get(me);
        const hops = Number(m.hops) || 0;
        if (typeof m.to !== 'string' || typeof m.text !== 'string' || typeof m.msg_id !== 'string' || typeof m.ts !== 'number') return ack('rejected_bad_request');
        const d = { type: 'deliver', from: me, key_id: s.key_id, to: m.to, text: m.text, msg_id: m.msg_id, ts: m.ts, hops, reply_to: m.reply_to ?? null, sig: m.sig };
        if (!keys.has(s.key_id) || !verifyB64(keys.get(s.key_id).key, msgPayload(d), m.sig)) return ack('rejected_bad_signature');
        if (Math.abs(relay_ts - m.ts) > MAX_SKEW_MS) return ack('rejected_clock_skew');
        if (hops > HOP_LIMIT) { log(`hop limit ${me} -> ${m.to}`); return ack('rejected_hop_limit'); }
        if (overRate(me)) { log(`rate limit ${me}`); return ack('rejected_rate_limit'); }
        if (!known.has(m.to)) return ack('unknown_recipient');
        if (store.pendingCount(m.to) >= QUEUE_MAX) return ack('rejected_queue_full');
        store.addPending(d); // kept until the recipient sends `received`
        const target = sessions.get(m.to);
        if (target) { send(target.ws, { ...d, relay_ts }); log(`${me} -> ${m.to} [${m.msg_id}] hops=${hops}`); return ack('delivered'); }
        log(`${me} -> ${m.to} [${m.msg_id}] queued`);
        return ack('queued');
      }

      send(ws, { type: 'error', error: 'unknown_type' });
    });

    ws.on('close', () => {
      clearTimeout(authTimer);
      if (me && sessions.get(me)?.ws === ws) {
        sessions.delete(me);
        if (known.has(me)) { known.get(me).lastSeen = Date.now(); store.touch(me, Date.now()); }
        log(`- ${me}`);
        event('disconnected', { name: me });
      }
    });
  });

  const timer = setInterval(() => {
    for (const ws of wss.clients) {
      if (Date.now() - ws.alive > DEAD_MS) { ws.terminate(); continue; }
      ws.ping();
    }
  }, PING_MS);

  https.listen(port, host);
  return {
    fingerprint,
    reloadKeys,
    store,
    ready: new Promise((r) => https.on('listening', r)),
    port: () => https.address().port,
    close: () => {
      clearInterval(timer); clearInterval(purgeTimer); unwatchFile(keysFile, reloadKeys);
      for (const ws of wss.clients) ws.terminate();
      return new Promise((r) => wss.close(() => https.close(() => { store.close(); r(); })));
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const host = process.env.COMMS_RELAY_HOST || '127.0.0.1';
  const port = Number(process.env.COMMS_RELAY_PORT || 8790);
  const r = startRelay({ host, port, log: (s) => console.log(`${new Date().toISOString()} ${s}`) });
  r.ready.then(() => console.log(`comms relay listening on wss://${host}:${port}\ncert fingerprint ${r.fingerprint}`));
  const stop = () => r.close().then(() => process.exit(0));
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}
