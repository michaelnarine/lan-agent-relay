// Relay + auth tests: npm test
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import WebSocket from 'ws';
import { startRelay, isLanAddress } from '../relay/server.js';
import { isLoopback } from '../relay/ui.js';
import { createWatchdog } from '../lib/watchdog.js';
import { get as httpsGet, request as httpsRequest, createServer as createHttpsServer } from 'node:https';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import {
  newKeyPair, keyId, loadPrivateKey, parseAuthorizedKeys, authPayload, msgPayload, signB64,
  checkIncoming, MAX_AGE_MS, KEY_PREFIX,
} from '../lib/auth.js';

const dir = mkdtempSync(join(tmpdir(), 'comms-test-'));
const certFile = join(dir, 'relay.crt');
const keyFile = join(dir, 'relay.key');
const keysFile = join(dir, 'authorized_keys');
const dbFile = join(dir, 'relay.db');

function machine(label) {
  const { privatePem, publicB64 } = newKeyPair();
  return { label, priv: loadPrivateKey(privatePem), b64: publicB64, key_id: keyId(publicB64), line: `${KEY_PREFIX} ${publicB64} ${label}` };
}
const A = machine('pc');      // enrolled
const B = machine('mac');     // enrolled
const X = machine('intruder'); // never enrolled
const keysText = () => readFileSync(keysFile, 'utf8');

let relay, url;
before(async () => {
  execFileSync('openssl', ['ecparam', '-genkey', '-name', 'prime256v1', '-noout', '-out', keyFile]);
  execFileSync('openssl', ['req', '-new', '-x509', '-key', keyFile, '-out', certFile, '-days', '1', '-subj', '/CN=comms-test']);
  writeFileSync(keysFile, `${A.line}\n${B.line}\n`);
  await boot();
});
after(() => relay.close());

async function boot() {
  relay = startRelay({ host: '127.0.0.1', port: 0, certFile, keyFile, keysFile, dbFile, tokenFile: join(dir, 'admin.token'), log: () => {} });
  await relay.ready;
  url = `wss://127.0.0.1:${relay.port()}`;
}

// A test client that speaks the real protocol. `as` is the key it signs with;
// `claimKeyId` lets a test claim a different key than the one it holds.
async function client(name, as, { claimKeyId = as.key_id, relayFp, autoConfirm = true } = {}) {
  const ws = new WebSocket(url, { rejectUnauthorized: false });
  const inbox = [];
  const waiters = [];
  let closed = null;
  ws.on('message', (raw) => {
    const m = JSON.parse(raw);
    if (m.type === 'challenge') {
      const sig = signB64(as.priv, authPayload({ nonce: m.nonce, relayFp: relayFp ?? relay.fingerprint, key_id: claimKeyId, name }));
      return ws.send(JSON.stringify({ type: 'auth', sig }));
    }
    if (m.type === 'deliver' && autoConfirm) ws.send(JSON.stringify({ type: 'received', msg_id: m.msg_id }));
    const w = waiters.find((w) => w.pred(m));
    if (w) { waiters.splice(waiters.indexOf(w), 1); w.resolve(m); } else inbox.push(m);
  });
  ws.on('close', (code) => { closed = code; for (const w of waiters.splice(0)) w.resolve({ type: 'closed', code }); });
  await new Promise((r, j) => { ws.on('open', r); ws.on('error', j); });
  const next = (pred, ms = 2000) => {
    const i = inbox.findIndex(pred);
    if (i >= 0) return Promise.resolve(inbox.splice(i, 1)[0]);
    if (closed !== null) return Promise.resolve({ type: 'closed', code: closed });
    return new Promise((resolve, reject) => {
      waiters.push({ pred, resolve });
      setTimeout(() => reject(new Error(`timeout waiting in ${name}`)), ms);
    });
  };
  ws.send(JSON.stringify({ type: 'hello', key_id: claimKeyId, name, machine: as.label, cwd: '/tmp' }));
  const first = await next((m) => m.type === 'welcome' || m.type === 'error');
  const raw = (obj) => ws.send(JSON.stringify(obj));
  const makeMsg = (to, text, extra = {}) => {
    const m = { from: name, key_id: as.key_id, to, msg_id: `${name}-${Math.random().toString(36).slice(2)}`, ts: Date.now(), hops: 0, reply_to: null, text, ...extra };
    m.sig = signB64(as.priv, msgPayload(m));
    return m;
  };
  const msg = (to, text, extra) => { const m = makeMsg(to, text, extra); raw({ type: 'send', ...m }); return next((r) => r.type === 'ack' && r.msg_id === m.msg_id); };
  return { ws, first, next, raw, makeMsg, msg, close: () => new Promise((r) => { if (closed !== null) return r(); ws.once('close', r); ws.close(); }) };
}

// ---- network & transport ----
test('isLanAddress accepts loopback and private ranges only', () => {
  for (const a of ['127.0.0.1', '::1', '::ffff:192.168.1.5', '10.0.0.2', '172.16.0.1', '172.31.9.9', 'fd12:3456::1', 'fe80::1']) assert.ok(isLanAddress(a), a);
  for (const a of ['8.8.8.8', '172.32.0.1', '::ffff:1.1.1.1', '2606:4700::1']) assert.ok(!isLanAddress(a), a);
});

test('plain ws:// (no TLS) cannot connect', async () => {
  const ws = new WebSocket(url.replace('wss://', 'ws://'));
  const outcome = await new Promise((r) => { ws.on('open', () => r('open')); ws.on('error', () => r('error')); });
  assert.equal(outcome, 'error');
});

// ---- connection auth ----
test('an unenrolled machine is refused', async () => {
  const c = await client('sneaky', X);
  assert.equal(c.first.error, 'unknown_key');
});

test('claiming an enrolled key without holding it is refused', async () => {
  const c = await client('impostor', X, { claimKeyId: A.key_id });
  assert.equal(c.first.error, 'bad_signature');
});

test('a signature made for a different relay certificate (man in the middle) is refused', async () => {
  const c = await client('relayed', A, { relayFp: 'AA:'.repeat(31) + 'AA' });
  assert.equal(c.first.error, 'bad_signature');
});

// ---- messaging ----
test('two enrolled sessions exchange a signed message and reply', async () => {
  const a = await client('alpha', A);
  const b = await client('beta', B);
  assert.equal(a.first.type, 'welcome');
  assert.equal((await a.msg('beta', 'hello beta')).status, 'delivered');
  const d = await b.next((m) => m.type === 'deliver');
  assert.deepEqual([d.from, d.text, d.hops, d.key_id], ['alpha', 'hello beta', 0, A.key_id]);
  const check = checkIncoming(d, { me: 'beta', keys: parseAuthorizedKeys(keysText()), seen: new Map() });
  assert.deepEqual(check, { ok: true, label: 'pc' });
  assert.equal((await b.msg('alpha', 'hi alpha', { hops: 1, reply_to: d.msg_id })).status, 'delivered');
  assert.equal((await a.next((m) => m.type === 'deliver')).reply_to, d.msg_id);
  await a.close(); await b.close();
});

test('relay rejects a send with a bad or altered signature', async () => {
  const a = await client('gamma', A);
  await client('delta', B);
  const m = a.makeMsg('delta', 'original');
  a.raw({ type: 'send', ...m, text: 'altered' });
  assert.equal((await a.next((r) => r.type === 'ack' && r.msg_id === m.msg_id)).status, 'rejected_bad_signature');
  const forged = a.makeMsg('delta', 'x');
  forged.sig = signB64(X.priv, msgPayload(forged));
  a.raw({ type: 'send', ...forged });
  assert.equal((await a.next((r) => r.type === 'ack' && r.msg_id === forged.msg_id)).status, 'rejected_bad_signature');
  await a.close();
});

test('another machine cannot take a live or owned name; the same machine replaces its old connection', async () => {
  const a = await client('epsilon', A);
  assert.equal((await client('epsilon', B)).first.error, 'name_taken');
  // Same machine reconnecting (e.g. after sleep): the new connection wins, the old one gets 4001.
  const a2 = await client('epsilon', A);
  assert.equal(a2.first.type, 'welcome');
  assert.equal((await a.next((m) => m.type === 'closed')).code, 4001);
  await a2.close();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await client('epsilon', B)).first.error, 'name_owned_by_other_machine');
});

test('unknown recipient, then queued delivery for an offline session', async () => {
  const a = await client('zeta', A);
  assert.equal((await a.msg('nobody', 'x')).status, 'unknown_recipient');
  const e = await client('eta', B);
  await e.close();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await a.msg('eta', 'while you were out')).status, 'queued');
  const e2 = await client('eta', B);
  assert.equal((await e2.next((m) => m.type === 'deliver')).text, 'while you were out');
  await a.close(); await e2.close();
});

test('hop limit and rate limit reject', async () => {
  const a = await client('theta', A);
  const b = await client('iota', B);
  assert.equal((await a.msg('iota', 'loop', { hops: 5 })).status, 'rejected_hop_limit');
  const statuses = [];
  for (let i = 0; i < 11; i++) statuses.push((await a.msg('iota', `m${i}`)).status);
  // Hop-limited sends are rejected before the rate check, so 10 of the 11 get through.
  assert.equal(statuses.filter((s) => s === 'delivered').length, 10);
  assert.equal(statuses.at(-1), 'rejected_rate_limit');
  await a.close(); await b.close();
});

test('list shows online and offline sessions with machine labels', async () => {
  const a = await client('kappa', A);
  a.raw({ type: 'list', id: 'L1' });
  const r = await a.next((m) => m.type === 'sessions');
  const byName = Object.fromEntries(r.sessions.map((s) => [s.name, s]));
  assert.equal(byName.kappa.online, true);
  assert.equal(byName.kappa.label, 'pc');
  assert.equal(byName.alpha.online, false);
  await a.close();
});

// ---- receiver-side verification (does not trust the relay) ----
test('receiver drops forged, altered, misdirected, stale, future and replayed messages', () => {
  const keys = parseAuthorizedKeys(`${A.line}\n${B.line}\n`);
  const seen = new Map();
  const now = Date.now();
  const mk = (extra = {}, signer = A) => {
    const m = { from: 'alpha', key_id: signer.key_id, to: 'beta', msg_id: Math.random().toString(36), ts: now, hops: 0, reply_to: null, text: 'hi', ...extra };
    m.sig = signB64(signer.priv, msgPayload(m));
    return m;
  };
  const ok = mk();
  assert.equal(checkIncoming(ok, { me: 'beta', keys, seen, now }).ok, true);
  assert.equal(checkIncoming(ok, { me: 'beta', keys, seen, now }).reason, 'replay');
  assert.equal(checkIncoming({ ...mk(), text: 'altered' }, { me: 'beta', keys, seen, now }).reason, 'bad_signature');
  assert.equal(checkIncoming({ ...mk(), from: 'someone-else' }, { me: 'beta', keys, seen, now }).reason, 'bad_signature');
  assert.equal(checkIncoming(mk({ key_id: X.key_id }, X), { me: 'beta', keys, seen, now }).reason, 'unknown_key');
  const forgedAsA = mk(); forgedAsA.sig = signB64(X.priv, msgPayload(forgedAsA));
  assert.equal(checkIncoming(forgedAsA, { me: 'beta', keys, seen, now }).reason, 'bad_signature');
  assert.equal(checkIncoming(mk(), { me: 'gamma', keys, seen, now }).reason, 'wrong_recipient');
  assert.equal(checkIncoming(mk({ ts: now + 10 * 60_000 }), { me: 'beta', keys, seen, now }).reason, 'from_future');
  assert.equal(checkIncoming(mk({ ts: now - MAX_AGE_MS - 1 }), { me: 'beta', keys, seen, now }).reason, 'too_old');
});

// ---- revocation ----
test('revoking a key disconnects that machine and blocks reconnects', async () => {
  const b = await client('lambda', B);
  assert.equal(b.first.type, 'welcome');
  writeFileSync(keysFile, `${A.line}\n`);
  relay.reloadKeys();
  assert.equal((await b.next((m) => m.type === 'closed')).code, 4003);
  assert.equal((await client('lambda2', B)).first.error, 'unknown_key');
  writeFileSync(keysFile, `${A.line}\n${B.line}\n`);
  relay.reloadKeys();
});

// ---- hardening: persistence, at-least-once delivery, timestamps ----
test('acks and deliveries carry the relay timestamp', async () => {
  const a = await client('mu', A);
  const b = await client('nu', B);
  const before = Date.now();
  const ack = await a.msg('nu', 'timed');
  assert.ok(ack.relay_ts >= before && ack.relay_ts <= Date.now());
  const d = await b.next((m) => m.type === 'deliver');
  assert.equal(d.relay_ts, ack.relay_ts);
  await a.close(); await b.close();
});

test('a delivered but unconfirmed message is resent on reconnect, a confirmed one is not', async () => {
  const a = await client('xi', A);
  const b = await client('omicron', B, { autoConfirm: false });
  await a.msg('omicron', 'first');
  const d1 = await b.next((m) => m.type === 'deliver');
  assert.equal(d1.redelivery, undefined);
  await b.close(); // dropped before confirming
  await new Promise((r) => setTimeout(r, 50));
  const b2 = await client('omicron', B, { autoConfirm: false });
  const again = await b2.next((m) => m.type === 'deliver');
  assert.deepEqual([again.msg_id, again.redelivery], [d1.msg_id, true]);
  b2.raw({ type: 'received', msg_id: again.msg_id });
  await new Promise((r) => setTimeout(r, 50));
  await b2.close();
  await new Promise((r) => setTimeout(r, 50));
  const b3 = await client('omicron', B, { autoConfirm: false });
  await assert.rejects(b3.next((m) => m.type === 'deliver', 300), /timeout/);
  await a.close(); await b3.close();
});

test('queued messages and name ownership survive a relay restart', async () => {
  const p = await client('pi', B);
  await p.close();
  const a = await client('rho', A);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await a.msg('pi', 'survive the restart')).status, 'queued');
  await a.close();
  await relay.close();
  await boot();
  assert.equal((await client('pi', A)).first.error, 'name_owned_by_other_machine');
  const p2 = await client('pi', B);
  const d = await p2.next((m) => m.type === 'deliver');
  assert.equal(d.text, 'survive the restart');
  assert.equal(checkIncoming(d, { me: 'pi', keys: parseAuthorizedKeys(keysText()), seen: new Map() }).ok, true);
  await p2.close();
});

// ---- status page ----
function get(path, host = `127.0.0.1:${relay.port()}`) {
  return new Promise((resolve, reject) => {
    httpsGet({ host: '127.0.0.1', port: relay.port(), path, rejectUnauthorized: false, headers: { host } }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ code: res.statusCode, headers: res.headers, body }));
    }).on('error', reject);
  });
}

test('status page serves HTML with a strict CSP, and JSON status without message text', async () => {
  const a = await client('sigma', A);
  const b = await client('tau', B);
  await a.msg('tau', 'secret words that must not appear in status');
  const page = await get('/');
  assert.equal(page.code, 200);
  assert.match(page.headers['content-security-policy'], /script-src 'self'/);
  assert.match(page.body, /comms relay/);
  const st = await get('/api/status');
  assert.equal(st.code, 200);
  const d = JSON.parse(st.body);
  assert.deepEqual(d.machines.map((m) => m.label).sort(), ['mac', 'pc']);
  const sigma = d.sessions.find((s) => s.name === 'sigma');
  assert.equal(sigma.online, true);
  assert.equal(sigma.label, 'pc');
  assert.ok(d.machines.find((m) => m.label === 'pc').online >= 1);
  assert.ok(d.events.some((e) => e.kind === 'delivered' && e.from === 'sigma' && e.to === 'tau'));
  assert.ok(!st.body.includes('secret words'));
  await a.close(); await b.close();
});

test('status page rejects foreign Host headers (DNS rebinding) and unknown paths', async () => {
  assert.equal((await get('/api/status', 'evil.example:8790')).code, 421);
  assert.equal((await get('/nope')).code, 404);
  assert.ok(isLoopback('127.0.0.1') && isLoopback('::1') && !isLoopback('10.0.0.44'));
});

// ---- client-side liveness ----
test('watchdog fires when the relay goes silent, and on wake from sleep, but not while traffic flows', async () => {
  const fired = [];
  const w = createWatchdog({ deadMs: 150, tickMs: 20, wakeGapMs: 10_000, onDead: (r) => fired.push(r) });
  w.arm();
  const feed = setInterval(() => w.seen(), 30);
  await new Promise((r) => setTimeout(r, 300));
  assert.deepEqual(fired, []);
  clearInterval(feed);
  await new Promise((r) => setTimeout(r, 300));
  assert.deepEqual(fired, ['relay_silent']);
  w.stop();

  let t = 0; const woke = [];
  const w2 = createWatchdog({ deadMs: 60_000, tickMs: 20, wakeGapMs: 1000, now: () => t, onDead: (r) => woke.push(r) });
  w2.arm();
  t = 50_000; // the clock jumps as if the machine slept
  await new Promise((r) => setTimeout(r, 60));
  assert.deepEqual(woke, ['woke_from_sleep']);
  w2.stop();
});

test('the real shim reconnects when the relay goes silent (half-open socket after sleep)', async () => {
  // A fake relay that logs the shim in, then never sends anything again: no pings, no messages.
  const home = mkdtempSync(join(tmpdir(), 'comms-shim-'));
  writeFileSync(join(home, 'machine.key'), A.priv.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(join(home, 'authorized_keys'), `${A.line}\n`);
  const fp = relay.fingerprint;
  const server = createHttpsServer({ cert: readFileSync(certFile), key: readFileSync(keyFile) });
  const wss = new WebSocketServer({ server });
  let logins = 0;
  wss.on('connection', (ws) => {
    let channel = 'control';
    ws.on('message', (raw) => {
      const m = JSON.parse(raw);
      if (m.type === 'hello') { channel = m.channel === 'data' ? 'data' : 'control'; ws.send(JSON.stringify({ type: 'challenge', nonce: 'n' })); }
      if (m.type === 'auth' && channel === 'data') ws.send(JSON.stringify({ type: 'welcome_data', name: 'shimtest' }));
      if (m.type === 'auth' && channel === 'control') { logins++; ws.send(JSON.stringify({ type: 'welcome', name: 'shimtest', label: 'pc', sessions: [] })); }
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  writeFileSync(join(home, 'config.json'), JSON.stringify({ relayUrl: `wss://127.0.0.1:${server.address().port}`, relayCertFingerprint: fp }));
  const shim = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', fileURLToPath(new URL('../shim/server.js', import.meta.url))], {
    env: { ...process.env, COMMS_HOME: home, COMMS_NAME: 'shimtest', COMMS_STARTUP_GRACE_MS: '0', COMMS_DEAD_MS: '400', COMMS_WATCHDOG_TICK_MS: '50' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stderr = '';
  shim.stderr.on('data', (c) => (stderr += c));
  const rpc = (o) => shim.stdin.write(JSON.stringify(o) + '\n');
  rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
  rpc({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const deadline = Date.now() + 5000;
  while (logins < 2 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
  shim.kill();
  wss.close(); server.close();
  assert.ok(logins >= 2, `expected a reconnect, got ${logins} login(s). stderr:\n${stderr}`);
  assert.match(stderr, /looks dead \(relay_silent\)/);
});

// ---- removing stale sessions ----
function post(path, body, token) {
  return new Promise((resolve, reject) => {
    const req = httpsRequest({ host: '127.0.0.1', port: relay.port(), path, method: 'POST', rejectUnauthorized: false,
      headers: { host: `localhost:${relay.port()}`, 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) } }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ code: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.end(JSON.stringify(body));
  });
}

test('forget needs the admin token, refuses online names, and discards waiting messages', async () => {
  const token = readFileSync(join(dir, 'admin.token'), 'utf8').trim();
  assert.equal((await post('/api/forget', { names: ['x'] })).code, 401);
  assert.equal((await post('/api/forget', { names: ['x'] }, 'wrong')).code, 401);
  const live = await client('upsilon', A);
  const gone = await client('phi', B);
  await gone.close();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await live.msg('phi', 'for a session that will be forgotten')).status, 'queued');
  const r = JSON.parse((await post('/api/forget', { names: ['upsilon', 'phi', 'nobody'] }, token)).body).results;
  assert.deepEqual(r, [{ name: 'upsilon', result: 'online' }, { name: 'phi', result: 'forgotten', dropped: 1 }, { name: 'nobody', result: 'unknown' }]);
  assert.equal((await live.msg('phi', 'again')).status, 'unknown_recipient');
  // The name is free again, even for another machine.
  const taken = await client('phi', A);
  assert.equal(taken.first.type, 'welcome');
  await live.close(); await taken.close();
});

test('comms-admin sessions / forget / prune work against the running relay', async () => {
  // Async on purpose: the relay runs in this process, so a blocking exec would deadlock.
  const run = async (...args) => (await execFileAsync(process.execPath, ['--disable-warning=ExperimentalWarning', fileURLToPath(new URL('../bin/comms-admin', import.meta.url)), ...args],
    { env: { ...process.env, COMMS_HOME: dir, COMMS_RELAY_PORT: String(relay.port()) }, encoding: 'utf8', timeout: 10_000 })).stdout;
  const c = await client('chi', B);
  await c.close();
  await new Promise((r) => setTimeout(r, 50));
  assert.match(await run('sessions'), /offline\s+chi\s+mac/);
  assert.match(await run('forget', 'chi'), /forgot chi/);
  assert.doesNotMatch(await run('sessions'), /\bchi\b/);
  assert.match(await run('prune', '0'), /forgot|no sessions/);
  assert.doesNotMatch(await run('sessions'), /^offline/m);
});
