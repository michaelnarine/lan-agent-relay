// File transfer tests: npm test
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, existsSync, mkdirSync, statSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';
import { startRelay } from '../relay/server.js';
import { newKeyPair, keyId, loadPrivateKey, parseAuthorizedKeys, signB64, authPayload, KEY_PREFIX } from '../lib/auth.js';
import { filePayload, encodeChunk, decodeChunk, checkOffer, IncomingFile, safeName, newTransferId, prunePartials, ACK_EVERY } from '../lib/files.js';

const dir = mkdtempSync(join(tmpdir(), 'comms-files-'));
const certFile = join(dir, 'relay.crt');
const keyFile = join(dir, 'relay.key');
const keysFile = join(dir, 'authorized_keys');
const sha = (b) => createHash('sha256').update(b).digest('hex');

function machine(label) {
  const { privatePem, publicB64 } = newKeyPair();
  return { label, pem: privatePem, priv: loadPrivateKey(privatePem), key_id: keyId(publicB64), line: `${KEY_PREFIX} ${publicB64} ${label}` };
}
const A = machine('pc');
const B = machine('mac');
const X = machine('intruder');
const keys = () => parseAuthorizedKeys(`${A.line}\n${B.line}\n`);

let relay;
before(async () => {
  execFileSync('openssl', ['ecparam', '-genkey', '-name', 'prime256v1', '-noout', '-out', keyFile]);
  execFileSync('openssl', ['req', '-new', '-x509', '-key', keyFile, '-out', certFile, '-days', '1', '-subj', '/CN=comms-test']);
  writeFileSync(keysFile, `${A.line}\n${B.line}\n`);
  relay = startRelay({ host: '127.0.0.1', port: 0, certFile, keyFile, keysFile, dbFile: join(dir, 'relay.db'), tokenFile: join(dir, 'admin.token'), log: () => {} });
  await relay.ready;
});
after(() => relay.close());

const offerFrom = (m, { to = 'beta', size, data, signer = m, ...extra } = {}) => {
  const o = { from: 'alpha', key_id: m.key_id, to, transfer_id: newTransferId(), name: 'report.pdf', size: size ?? data.length, sha256: sha(data), chunk_size: 1 << 20, ts: Date.now(), ...extra };
  o.sig = signB64(signer.priv, filePayload(o));
  return o;
};

// ---- building blocks ----
test('chunk frames round-trip and file names are made safe', () => {
  const id = newTransferId();
  const c = decodeChunk(encodeChunk(id, 123456789, Buffer.from('hello')));
  assert.deepEqual([c.transfer_id, c.offset, c.data.toString()], [id, 123456789, 'hello']);
  assert.equal(safeName('../../etc/passwd'), 'passwd');
  assert.equal(safeName('..'), 'file');
  assert.equal(safeName('.bashrc'), 'bashrc');
  assert.equal(safeName('a<b>c:d|e?.txt'), 'a_b_c_d_e_.txt');
  assert.equal(safeName('C:\\Users\\x\\evil.exe'), 'C__Users_x_evil.exe');
});

test('receiver checks offers against its own key list', () => {
  const data = randomBytes(10);
  assert.equal(checkOffer(offerFrom(A, { data }), { me: 'beta', keys: keys() }).ok, true);
  assert.equal(checkOffer(offerFrom(A, { data }), { me: 'gamma', keys: keys() }).reason, 'wrong_recipient');
  assert.equal(checkOffer(offerFrom(X, { data }), { me: 'beta', keys: keys() }).reason, 'unknown_key');
  assert.equal(checkOffer(offerFrom(A, { data, signer: X }), { me: 'beta', keys: keys() }).reason, 'bad_signature');
  assert.equal(checkOffer({ ...offerFrom(A, { data }), size: 999 }, { me: 'beta', keys: keys() }).reason, 'bad_signature');
  assert.equal(checkOffer(offerFrom(A, { data, size: 50 }), { me: 'beta', keys: keys(), maxBytes: 10 }).reason, 'too_large');
  assert.equal(checkOffer(offerFrom(A, { data, ts: Date.now() - 10 * 60_000 }), { me: 'beta', keys: keys() }).reason, 'stale');
});

test('IncomingFile writes in order, acks, verifies the hash and never overwrites', async () => {
  const inbox = mkdtempSync(join(tmpdir(), 'inbox-'));
  const data = randomBytes(ACK_EVERY + 300_000);
  const acks = [];
  const mk = () => new IncomingFile(offerFrom(A, { data, name: 'report.pdf' }), { inbox, onAck: (n) => acks.push(n) });
  const f = mk(); await f.open();
  assert.equal(await f.write(0, data.subarray(0, ACK_EVERY)), null);
  const r = await f.write(ACK_EVERY, data.subarray(ACK_EVERY));
  assert.equal(r.ok, true);
  assert.equal(r.path, join(inbox, 'alpha', 'report.pdf'));
  assert.ok(readFileSync(r.path).equals(data));
  assert.deepEqual(acks, [ACK_EVERY, data.length]);
  const f2 = mk(); await f2.open();
  assert.equal((await f2.write(0, data)).path, join(inbox, 'alpha', 'report (1).pdf'));
  // Tampered data: the hash check fails and nothing is kept.
  const bad = new IncomingFile(offerFrom(A, { data }), { inbox }); await bad.open();
  const tampered = Buffer.from(data); tampered[5] ^= 1;
  assert.deepEqual([(await bad.write(0, tampered)).reason], ['hash_mismatch']);
  // Out-of-order data is refused.
  const ooo = new IncomingFile(offerFrom(A, { data }), { inbox }); await ooo.open();
  assert.equal((await ooo.write(100, data.subarray(100))).reason, 'out_of_order');
  assert.deepEqual(readdirSync(join(inbox, '.partial')), []);
  assert.deepEqual(readdirSync(join(inbox, 'alpha')).sort(), ['report (1).pdf', 'report.pdf']);
});

// ---- relay: a raw client that only speaks the protocol ----
async function rawClient(name, m, channel = 'control') {
  const ws = new WebSocket(`wss://127.0.0.1:${relay.port()}`, { rejectUnauthorized: false });
  const msgs = [];
  const waiters = [];
  ws.on('message', (raw, bin) => {
    if (bin) return msgs.push({ type: 'binary', raw });
    const x = JSON.parse(raw);
    if (x.type === 'challenge') return ws.send(JSON.stringify({ type: 'auth', sig: signB64(m.priv, authPayload({ nonce: x.nonce, relayFp: relay.fingerprint, key_id: m.key_id, name })) }));
    const w = waiters.find((w) => w.pred(x));
    if (w) { waiters.splice(waiters.indexOf(w), 1); w.resolve(x); } else msgs.push(x);
  });
  await new Promise((r) => ws.on('open', r));
  ws.send(JSON.stringify({ type: 'hello', channel, key_id: m.key_id, name, machine: m.label, cwd: '/tmp' }));
  const next = (pred) => {
    const i = msgs.findIndex(pred);
    if (i >= 0) return Promise.resolve(msgs.splice(i, 1)[0]);
    return new Promise((resolve, reject) => { waiters.push({ pred, resolve }); setTimeout(() => reject(new Error(`timeout in ${name}`)), 3000); });
  };
  const first = await next((x) => /welcome|error/.test(x.type));
  return { ws, first, next, msgs, json: (o) => ws.send(JSON.stringify(o)) };
}

test('IncomingFile keeps a partial after a dropped connection and resumes it; other failures discard', async () => {
  const inbox = mkdtempSync(join(tmpdir(), 'inbox-'));
  const data = randomBytes(3 * 1024 * 1024 + 777);
  const first = new IncomingFile(offerFrom(A, { data, name: 'big.bin' }), { inbox });
  assert.equal(await first.open(), null);
  await first.write(0, data.subarray(0, 1024 * 1024));
  assert.deepEqual(await first.fail('connection_lost'), { ok: false, reason: 'connection_lost', kept: 1024 * 1024 });
  assert.equal(readdirSync(join(inbox, '.partial')).length, 2); // .part + .json
  // A different file from the same sender does not pick up that partial.
  const other = new IncomingFile(offerFrom(A, { data: Buffer.from('other') }), { inbox }); await other.open();
  assert.equal(other.received, 0); await other.fail('rejected');
  // Same file again (new transfer id, new offer): resumes at 1 MiB, re-hashes, finishes intact.
  const again = new IncomingFile(offerFrom(A, { data, name: 'big.bin' }), { inbox });
  await again.open();
  assert.equal(again.received, 1024 * 1024);
  const r = await again.write(1024 * 1024, data.subarray(1024 * 1024));
  assert.equal(r.ok, true);
  assert.equal(r.resumedFrom, 1024 * 1024);
  assert.ok(readFileSync(r.path).equals(data));
  assert.deepEqual(readdirSync(join(inbox, '.partial')), []);
  // A partial whose sidecar doesn't match (e.g. truncated metadata) is thrown away, not trusted.
  const x = new IncomingFile(offerFrom(A, { data }), { inbox }); await x.open(); await x.write(0, data.subarray(0, 100)); await x.fail('stalled');
  writeFileSync(x.meta, '{"from":"alpha","size":1}');
  const y = new IncomingFile(offerFrom(A, { data }), { inbox }); await y.open();
  assert.equal(y.received, 0); await y.fail('rejected');
  // Stale partials are pruned.
  const z = new IncomingFile(offerFrom(A, { data }), { inbox }); await z.open(); await z.fail('stalled');
  const old = Date.now() / 1000 - 10 * 86400;
  for (const f of readdirSync(join(inbox, '.partial'))) utimesSync(join(inbox, '.partial', f), old, old);
  assert.equal(await prunePartials(inbox), 2);
});

test('relay: data connection needs a live session of the same machine, and out-of-order chunks abort', async () => {
  assert.equal((await rawClient('ghost', A, 'data')).first.error, 'no_control_session');
  const a = await rawClient('alpha', A); const ad = await rawClient('alpha', A, 'data');
  const b = await rawClient('beta', B); const bd = await rawClient('beta', B, 'data');
  assert.equal(ad.first.type, 'welcome_data');
  assert.equal((await rawClient('beta', A, 'data')).first.error, 'no_control_session'); // other machine's name
  const data = randomBytes(2000);
  const o = offerFrom(A, { data });
  a.json({ type: 'file_offer', ...o });
  assert.equal((await a.next((x) => x.type === 'file_status')).status, 'offered');
  const got = await b.next((x) => x.type === 'file_offer');
  assert.equal(checkOffer(got, { me: 'beta', keys: keys() }).ok, true);
  b.json({ type: 'file_accept', transfer_id: o.transfer_id });
  await a.next((x) => x.type === 'file_accept');
  ad.ws.send(encodeChunk(o.transfer_id, 0, data.subarray(0, 1000)), { binary: true });
  ad.ws.send(encodeChunk(o.transfer_id, 1500, data.subarray(1500)), { binary: true }); // skips bytes
  assert.equal((await a.next((x) => x.type === 'file_abort')).reason, 'bad_chunk');
  assert.equal((await b.next((x) => x.type === 'file_abort')).reason, 'bad_chunk');
  for (const c of [a, ad, b, bd]) c.ws.close();
  await new Promise((r) => setTimeout(r, 50));
});

test('relay: offers to an offline or unknown session are refused', async () => {
  const a = await rawClient('alpha2', A); await rawClient('alpha2', A, 'data');
  const o = offerFrom(A, { data: Buffer.from('x'), to: 'nobody', from: 'alpha2' });
  o.sig = signB64(A.priv, filePayload(o));
  a.json({ type: 'file_offer', ...o });
  assert.equal((await a.next((x) => x.type === 'file_status')).status, 'unknown_recipient');
  a.ws.close();
});

// ---- end to end: two real shims, two machine keys, one real relay ----
function startShim(name, m, home = mkdtempSync(join(tmpdir(), `shim-${name}-`)), env = {}) {
  writeFileSync(join(home, 'machine.key'), m.pem, { mode: 0o600 });
  writeFileSync(join(home, 'authorized_keys'), `${A.line}\n${B.line}\n`);
  writeFileSync(join(home, 'config.json'), JSON.stringify({ relayUrl: `wss://127.0.0.1:${relay.port()}`, relayCertFingerprint: relay.fingerprint }));
  const inbox = join(home, 'inbox');
  const p = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', fileURLToPath(new URL('../shim/server.js', import.meta.url))], {
    env: { ...process.env, COMMS_HOME: home, COMMS_NAME: name, COMMS_INBOX: inbox, COMMS_CWD: home, COMMS_STARTUP_GRACE_MS: '0', ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let buf = '';
  let stderr = '';
  const notes = [];
  const replies = new Map();
  p.stderr.on('data', (c) => (stderr += c));
  p.stdout.on('data', (c) => {
    buf += c;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.method === 'notifications/claude/channel') notes.push(msg.params);
      else if (msg.id !== undefined) replies.get(msg.id)?.(msg);
    }
  });
  let id = 0;
  const rpc = (method, params) => new Promise((resolve) => { const n = ++id; replies.set(n, resolve); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n'); });
  const notify = (method) => p.stdin.write(JSON.stringify({ jsonrpc: '2.0', method }) + '\n');
  const call = async (tool, args) => (await rpc('tools/call', { name: tool, arguments: args })).result;
  const until = async (pred, ms = 10_000) => { const end = Date.now() + ms; while (!pred()) { if (Date.now() > end) throw new Error(`timeout (${name}); stderr:\n${stderr}`); await new Promise((r) => setTimeout(r, 25)); } };
  return { p, home, inbox, notes, call, until, init: async () => { await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } }); notify('notifications/initialized'); }, stderr: () => stderr };
}

test('end to end: a file (12 MB, or COMMS_E2E_MB) goes pc -> mac through the relay, verified, with notes on both sides', { timeout: 60_000 }, async () => {
  const pc = startShim('pcsession', A);
  const mac = startShim('macsession', B);
  try {
    await pc.init(); await mac.init();
    await pc.until(() => /authenticated/.test(pc.stderr()));
    await mac.until(() => /authenticated/.test(mac.stderr()));
    await new Promise((r) => setTimeout(r, 300)); // data connections
    const data = process.env.COMMS_E2E_MB ? Buffer.alloc(Number(process.env.COMMS_E2E_MB) * 1024 * 1024, 7) : randomBytes(12 * 1024 * 1024 + 12345);
    mkdirSync(join(pc.home, 'out'));
    writeFileSync(join(pc.home, 'out', 'dataset.bin'), data);
    const r = await pc.call('send_file', { to: 'macsession', path: 'out/dataset.bin' });
    assert.ok(!r.isError, r.content[0].text);
    assert.match(r.content[0].text, /accepted "dataset.bin"/);
    await mac.until(() => mac.notes.some((n) => n.meta.event === 'file_received'), 30_000);
    await pc.until(() => pc.notes.some((n) => n.meta.event === 'file_delivered'), 30_000);
    const got = join(mac.inbox, 'pcsession', 'dataset.bin');
    assert.ok(readFileSync(got).equals(data));
    const rec = mac.notes.find((n) => n.meta.event === 'file_received');
    assert.deepEqual([rec.meta.from, rec.meta.machine, rec.meta.verified], ['pcsession', 'pc', 'true']);
    assert.match(rec.content, /SHA-256 verified/);
    assert.ok(!existsSync(join(mac.inbox, '.partial')) || readdirSync(join(mac.inbox, '.partial')).length === 0);
    assert.match((await pc.call('transfers', {})).content[0].text, /done\s+→ macsession "dataset.bin"/);
    // Refusals come back as tool errors.
    assert.match((await pc.call('send_file', { to: 'macsession', path: 'nope.bin' })).content[0].text, /No such file/);
    assert.match((await pc.call('send_file', { to: 'nobody', path: 'out/dataset.bin' })).content[0].text, /unknown_recipient/);
  } finally { pc.p.kill(); mac.p.kill(); }
});

test('end to end: the receiver restarts mid-transfer and the sender resumes where it stopped', { timeout: 90_000 }, async () => {
  const fast = { COMMS_RESUME_DELAY_MS: '300' };
  const pc = startShim('pcresume', A, undefined, fast);
  let mac = startShim('macresume', B);
  const macHome = mac.home;
  try {
    await pc.init(); await mac.init();
    await pc.until(() => /authenticated/.test(pc.stderr()));
    await mac.until(() => /authenticated/.test(mac.stderr()));
    await new Promise((r) => setTimeout(r, 300));
    const data = randomBytes(300 * 1024 * 1024);
    writeFileSync(join(pc.home, 'big.bin'), data);
    const r = await pc.call('send_file', { to: 'macresume', path: 'big.bin' });
    assert.ok(!r.isError, r.content[0].text);
    // Kill the receiving session once part of the file is on disk.
    const partialDir = join(mac.inbox, '.partial');
    const partSize = () => { try { const f = readdirSync(partialDir).find((n) => n.endsWith('.part')); return f ? statSync(join(partialDir, f)).size : 0; } catch { return 0; } };
    await mac.until(() => partSize() > 40 * 1024 * 1024, 30_000);
    mac.p.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 300));
    const kept = partSize();
    assert.ok(kept > 0 && kept < data.length, `kept ${kept}`);
    await pc.until(() => /interrupted .*will resume/.test(pc.stderr()), 10_000);
    // Same machine, same inbox, new session process.
    mac = startShim('macresume', B, macHome);
    await mac.init();
    await mac.until(() => mac.notes.some((n) => n.meta.event === 'file_received'), 60_000);
    await pc.until(() => pc.notes.some((n) => n.meta.event === 'file_delivered'), 30_000);
    assert.ok(readFileSync(join(mac.inbox, 'pcresume', 'big.bin')).equals(data));
    const rec = mac.notes.find((n) => n.meta.event === 'file_received');
    assert.match(rec.content, /resumed: .* was already here/);
    assert.match(pc.notes.find((n) => n.meta.event === 'file_delivered').content, /interrupted 1 time\(s\) and resumed from/);
    const done = relay.status().transfers.recent.find((t) => t.to === 'macresume' && t.state === 'done');
    assert.ok(done.resumedFrom > 0 && done.resumedFrom <= kept, `resumedFrom ${done.resumedFrom}, kept ${kept}`);
    assert.deepEqual(readdirSync(partialDir), []);
  } finally { pc.p.kill(); mac.p.kill(); }
});
