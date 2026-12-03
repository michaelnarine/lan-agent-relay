// File transfers for the comms shim.
// A second, authenticated WebSocket ("data connection") carries binary chunks so chat
// never waits behind a file. Offers, accepts, acks and results travel on the normal
// connection. The receiver verifies the signed manifest and the SHA-256 of the data.
import WebSocket from 'ws';
import { open, stat, realpath } from 'node:fs/promises';
import { resolve, sep, basename } from 'node:path';
import { authPayload, signB64 } from '../lib/auth.js';
import {
  filePayload, encodeChunk, decodeChunk, checkOffer, IncomingFile, sha256File, newTransferId, safeName,
  CHUNK_SIZE, WINDOW_BYTES, MAX_FILE_BYTES,
} from '../lib/files.js';

const fmtBytes = (n) => (n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(2)} GB` : n >= 1024 ** 2 ? `${(n / 1024 ** 2).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
const rate = (bytes, ms) => `${fmtBytes(bytes / Math.max(ms / 1000, 0.001))}/s`;

export function createTransfers({ name, keyId, priv, relayUrl, relayFp, machine, cwd, sendControl, notify, log, loadKeys }) {
  let data = null;          // data WebSocket
  let dataReady = false;
  let controlUp = false;
  const outgoing = new Map(); // transfer_id -> state
  const incoming = new Map(); // transfer_id -> { file: IncomingFile, ... }
  const waiters = new Map();  // `${id}:${kind}` -> resolve
  const history = [];         // finished transfers, newest last

  const wait = (id, kind, ms) => new Promise((res) => {
    const key = `${id}:${kind}`;
    const t = setTimeout(() => { waiters.delete(key); res(null); }, ms);
    waiters.set(key, (v) => { clearTimeout(t); waiters.delete(key); res(v); });
  });
  const wake = (id, kind, v) => waiters.get(`${id}:${kind}`)?.(v);
  const finish = (t, state, extra = {}) => {
    Object.assign(t, { state, endedAt: Date.now(), ...extra });
    history.push(t);
    if (history.length > 50) history.shift();
  };

  // --- data connection ---
  function openData() {
    if (!controlUp || data) return;
    const sock = new WebSocket(relayUrl, { rejectUnauthorized: false, maxPayload: CHUNK_SIZE + 1024 });
    data = sock;
    sock.on('upgrade', (res) => { if (res.socket.getPeerCertificate?.()?.fingerprint256 !== relayFp) { log('data connection: relay certificate mismatch'); sock.terminate(); } });
    sock.on('open', () => sock.send(JSON.stringify({ type: 'hello', channel: 'data', key_id: keyId, name, machine, cwd })));
    sock.on('message', (raw, isBinary) => {
      if (isBinary) return onChunk(raw);
      let m; try { m = JSON.parse(raw); } catch { return; }
      if (m.type === 'challenge') return sock.send(JSON.stringify({ type: 'auth', sig: signB64(priv, authPayload({ nonce: m.nonce, relayFp, key_id: keyId, name })) }));
      if (m.type === 'welcome_data') { dataReady = true; return; }
      if (m.type === 'error') log(`data connection refused: ${m.error}`);
    });
    sock.on('close', () => {
      if (data !== sock) return;
      data = null; dataReady = false;
      for (const t of outgoing.values()) wake(t.id, 'ack', null);
      if (controlUp) setTimeout(openData, 1000);
    });
    sock.on('error', () => {});
  }

  // --- receiving ---
  async function onOffer(m) {
    const check = checkOffer(m, { me: name, keys: loadKeys() });
    const reject = (reason) => { log(`rejected file offer ${m.transfer_id} from ${m.from}: ${reason}`); sendControl({ type: 'file_reject', transfer_id: m.transfer_id, reason }); };
    if (!check.ok) return reject(check.reason);
    if (!dataReady) return reject('not_ready');
    const t = { id: m.transfer_id, dir: 'in', peer: m.from, machine: check.label, name: safeName(m.name), size: m.size, sha256: m.sha256, done: 0, state: 'receiving', startedAt: Date.now() };
    const file = new IncomingFile(m, { onAck: (received) => { t.done = received; sendControl({ type: 'file_ack', transfer_id: t.id, received }); } });
    try {
      const early = await file.open();
      incoming.set(t.id, { t, file });
      sendControl({ type: 'file_accept', transfer_id: t.id });
      if (early) return complete(t, early);
    } catch (e) { return reject(e.message === 'not_enough_disk_space' ? e.message : 'cannot_write'); }
  }

  function onChunk(raw) {
    const c = decodeChunk(raw);
    const entry = c && incoming.get(c.transfer_id);
    if (!entry) return;
    entry.file.write(c.offset, c.data).then((result) => result && complete(entry.t, result));
  }

  function complete(t, result) {
    incoming.delete(t.id);
    sendControl({ type: 'file_done', transfer_id: t.id, ok: result.ok, reason: result.reason, sha256: result.sha256, path_name: result.ok ? basename(result.path) : undefined });
    const ms = Date.now() - t.startedAt;
    if (result.ok) {
      finish(t, 'done', { path: result.path });
      log(`received ${t.name} (${fmtBytes(t.size)}) from ${t.peer} in ${(ms / 1000).toFixed(1)} s`);
      notify(`Received file "${t.name}" (${fmtBytes(t.size)}) from ${t.peer} on ${t.machine}. SHA-256 verified. Saved at ${result.path}`,
        { from: t.peer, machine: String(t.machine).replace(/[^\w.-]/g, '_'), event: 'file_received', transfer_id: t.id, verified: 'true' });
    } else {
      finish(t, 'failed', { reason: result.reason });
      log(`file ${t.name} from ${t.peer} failed: ${result.reason}`);
    }
  }

  // --- sending ---
  async function sendFile(to, pathArg) {
    if (!controlUp || !dataReady) return { ok: false, error: 'Not connected to the relay (or the data connection is still starting); try again shortly.' };
    const path = resolve(cwd, String(pathArg));
    let st;
    try { st = await stat(path); } catch { return { ok: false, error: `No such file: ${path}` }; }
    if (!st.isFile()) return { ok: false, error: `Not a regular file: ${path}` };
    if (st.size > MAX_FILE_BYTES()) return { ok: false, error: `File is ${fmtBytes(st.size)}; the limit is ${fmtBytes(MAX_FILE_BYTES())} (COMMS_MAX_FILE_BYTES).` };
    const roots = (process.env.COMMS_SEND_ROOTS || '').split(':').filter(Boolean);
    if (roots.length) {
      const real = await realpath(path);
      const allowed = await Promise.all(roots.map((r) => realpath(r).catch(() => null)));
      if (!allowed.some((r) => r && (real === r || real.startsWith(r + sep)))) return { ok: false, error: `${path} is outside the folders allowed by COMMS_SEND_ROOTS.` };
    }
    const sha256 = await sha256File(path);
    const offer = { from: name, key_id: keyId, to, transfer_id: newTransferId(), name: safeName(basename(path)), size: st.size, sha256, chunk_size: CHUNK_SIZE, ts: Date.now() };
    offer.sig = signB64(priv, filePayload(offer));
    const t = { id: offer.transfer_id, dir: 'out', peer: to, name: offer.name, path, size: st.size, sha256, done: 0, acked: 0, state: 'offered', startedAt: Date.now() };
    outgoing.set(t.id, t);
    const statusP = wait(t.id, 'status', 10_000);
    const answerP = wait(t.id, 'answer', 30_000);
    sendControl({ type: 'file_offer', ...offer });
    const status = await statusP;
    if (status !== 'offered') { outgoing.delete(t.id); finish(t, 'failed', { reason: status ?? 'no_answer_from_relay' }); return { ok: false, error: `Relay refused the transfer: ${status ?? 'no answer'}` }; }
    const answer = await answerP;
    if (answer?.type !== 'file_accept') {
      outgoing.delete(t.id);
      const reason = answer?.reason ?? 'no_answer_from_recipient';
      finish(t, 'rejected', { reason });
      if (!answer) sendControl({ type: 'file_abort', transfer_id: t.id, reason });
      return { ok: false, error: `${to} did not accept the file: ${reason}` };
    }
    t.state = 'sending';
    t.startedAt = Date.now();
    pump(t).catch((e) => abortOut(t, `read_error: ${e.message}`));
    return { ok: true, t };
  }

  async function pump(t) {
    const fh = await open(t.path, 'r');
    try {
      const buf = Buffer.allocUnsafe(CHUNK_SIZE);
      while (t.done < t.size && t.state === 'sending') {
        while (t.done - t.acked >= WINDOW_BYTES && t.state === 'sending') {
          const ok = await wait(t.id, 'ack', 120_000);
          if (ok === null && t.done - t.acked >= WINDOW_BYTES) return abortOut(t, 'stalled');
        }
        if (!dataReady || !data) return abortOut(t, 'data_connection_lost');
        const { bytesRead } = await fh.read(buf, 0, Math.min(CHUNK_SIZE, t.size - t.done), t.done);
        if (!bytesRead) return abortOut(t, 'file_changed_while_sending');
        data.send(encodeChunk(t.id, t.done, Buffer.from(buf.subarray(0, bytesRead))), { binary: true });
        t.done += bytesRead;
      }
    } finally { await fh.close(); }
    // All bytes sent; the receiver's file_done (after hash check) finishes the transfer.
  }

  function abortOut(t, reason) {
    if (t.state !== 'sending' && t.state !== 'offered') return;
    outgoing.delete(t.id);
    finish(t, 'failed', { reason });
    sendControl({ type: 'file_abort', transfer_id: t.id, reason });
    notify(`Sending "${t.name}" to ${t.peer} failed: ${reason}.`, { event: 'file_send_failed', transfer_id: t.id });
  }

  // --- control messages from the relay ---
  function onControlMessage(m) {
    const t = outgoing.get(m.transfer_id);
    switch (m.type) {
      case 'file_offer': return onOffer(m);
      case 'file_status': return wake(m.transfer_id, 'status', m.status);
      case 'file_accept': case 'file_reject': return wake(m.transfer_id, 'answer', m);
      case 'file_ack':
        if (t) { t.acked = Math.max(t.acked, Number(m.received) || 0); wake(t.id, 'ack', true); }
        return;
      case 'file_done': {
        if (!t) return;
        outgoing.delete(t.id);
        const ms = Date.now() - t.startedAt;
        if (m.ok) {
          finish(t, 'done', { remotePath: m.path_name });
          notify(`File "${t.name}" (${fmtBytes(t.size)}) was delivered to ${t.peer} and its SHA-256 verified there, in ${(ms / 1000).toFixed(1)} s (${rate(t.size, ms)}).`,
            { event: 'file_delivered', to: t.peer, transfer_id: t.id });
        } else {
          finish(t, 'failed', { reason: m.reason });
          notify(`File "${t.name}" did not arrive intact at ${t.peer}: ${m.reason}.`, { event: 'file_send_failed', transfer_id: t.id });
        }
        return;
      }
      case 'file_abort': {
        if (t) { outgoing.delete(t.id); finish(t, 'failed', { reason: m.reason }); wake(t.id, 'ack', null); wake(t.id, 'answer', { type: 'file_reject', reason: m.reason });
          notify(`Sending "${t.name}" to ${t.peer} was aborted: ${m.reason}.`, { event: 'file_send_failed', transfer_id: t.id }); }
        const inc = incoming.get(m.transfer_id);
        if (inc) { incoming.delete(m.transfer_id); inc.file.fail(m.reason); finish(inc.t, 'failed', { reason: m.reason }); }
        return;
      }
    }
  }

  function summary() {
    const now = Date.now();
    const line = (t) => {
      const pct = t.size ? Math.floor((t.done / t.size) * 100) : 100;
      const arrow = t.dir === 'out' ? `→ ${t.peer}` : `← ${t.peer}`;
      const speed = t.state === 'sending' || t.state === 'receiving' ? `, ${rate(t.done, now - t.startedAt)}` : '';
      const extra = t.reason ? ` (${t.reason})` : t.path && t.dir === 'in' ? ` → ${t.path}` : '';
      return `${t.state.padEnd(9)} ${arrow} "${t.name}" ${fmtBytes(t.done)} / ${fmtBytes(t.size)} (${pct}%${speed})${extra}  [${t.id}]`;
    };
    const active = [...outgoing.values(), ...[...incoming.values()].map((e) => e.t)];
    const rows = [...active.map(line), ...history.slice(-10).reverse().map(line)];
    return rows.length ? rows.join('\n') : 'No file transfers yet.';
  }

  return {
    controlUp() { controlUp = true; openData(); },
    controlDown() {
      controlUp = false;
      data?.terminate();
      for (const t of [...outgoing.values()]) { outgoing.delete(t.id); finish(t, 'failed', { reason: 'connection_lost' }); wake(t.id, 'ack', null); }
      for (const [id, e] of incoming) { incoming.delete(id); e.file.fail('connection_lost'); finish(e.t, 'failed', { reason: 'connection_lost' }); }
    },
    onControlMessage,
    sendFile,
    summary,
    fmtBytes,
  };
}
