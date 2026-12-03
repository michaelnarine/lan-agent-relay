// File transfers for the comms shim.
// A second, authenticated WebSocket ("data connection") carries binary chunks so chat
// never waits behind a file. Offers, accepts, acks and results travel on the normal
// connection. The receiver verifies the signed manifest and the SHA-256 of the data.
//
// Resume: if a transfer is interrupted (connection lost, either side restarted), the
// receiver keeps the partial file, keyed by sender + SHA-256. The sender keeps the
// transfer parked and re-offers it automatically (new signed offer, same file) once it
// can; the receiver answers with how much it already has, and sending continues there.
import WebSocket from 'ws';
import { open, stat, realpath } from 'node:fs/promises';
import { resolve, sep, basename } from 'node:path';
import { authPayload, signB64 } from '../lib/auth.js';
import {
  filePayload, encodeChunk, decodeChunk, checkOffer, IncomingFile, sha256File, newTransferId, safeName, prunePartials,
  CHUNK_SIZE, WINDOW_BYTES, MAX_FILE_BYTES, RESUMABLE,
} from '../lib/files.js';

const fmtBytes = (n) => (n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(2)} GB` : n >= 1024 ** 2 ? `${(n / 1024 ** 2).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
const rate = (bytes, ms) => `${fmtBytes(bytes / Math.max(ms / 1000, 0.001))}/s`;
// Relay answers that mean "not now" rather than "no": worth retrying a parked transfer.
const RETRY_STATUS = new Set(['recipient_offline', 'sender_not_ready', 'rejected_rate_limit', 'no_answer_from_relay', 'no_answer_from_recipient']);

export function createTransfers({ name, keyId, priv, relayUrl, relayFp, machine, cwd, sendControl, notify, log, loadKeys }) {
  const RESUME_DELAY_MS = Number(process.env.COMMS_RESUME_DELAY_MS || 5000);
  const RESUME_ATTEMPTS = Number(process.env.COMMS_RESUME_ATTEMPTS || 10);
  const RESUME_WINDOW_MS = Number(process.env.COMMS_RESUME_WINDOW_MS || 30 * 60_000);

  let data = null;          // data WebSocket
  let dataReady = false;
  let controlUp = false;
  const outgoing = new Map(); // wire transfer_id -> transfer being offered or sent
  const parked = new Set();   // interrupted outgoing transfers waiting to resume
  const incoming = new Map(); // wire transfer_id -> { t, file }
  const waiters = new Map();  // `${id}:${kind}` -> resolve
  const history = [];         // finished transfers, newest last

  prunePartials().then((n) => n && log(`removed ${n} stale partial file(s)`)).catch(() => {});

  const wait = (id, kind, ms) => new Promise((res) => {
    const key = `${id}:${kind}`;
    const t = setTimeout(() => { waiters.delete(key); res(null); }, ms);
    waiters.set(key, (v) => { clearTimeout(t); waiters.delete(key); res(v); });
  });
  const wake = (id, kind, v) => waiters.get(`${id}:${kind}`)?.(v);
  const finish = (t, state, extra = {}) => {
    Object.assign(t, { state, endedAt: Date.now(), ...extra });
    clearTimeout(t.timer);
    parked.delete(t);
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
      if (m.type === 'welcome_data') { dataReady = true; for (const t of parked) scheduleResume(t, 500); return; }
      if (m.type === 'error') log(`data connection refused: ${m.error}`);
    });
    sock.on('close', () => {
      if (data !== sock) return;
      data = null; dataReady = false;
      for (const t of [...outgoing.values()]) interrupt(t, 'data_connection_lost');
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
    if ([...incoming.values()].some((e) => e.file.partial === file.partial)) return reject('already_receiving');
    try {
      incoming.set(t.id, { t, file });
      const early = await file.open();
      t.done = t.resumedFrom = file.received;
      if (file.resumedFrom) log(`resuming ${t.name} from ${t.peer} at ${fmtBytes(file.resumedFrom)}`);
      sendControl({ type: 'file_accept', transfer_id: t.id, offset: file.received });
      if (early) return complete(t, early);
    } catch (e) {
      incoming.delete(t.id);
      return reject(e.message === 'not_enough_disk_space' ? e.message : 'cannot_write');
    }
  }

  function onChunk(raw) {
    const c = decodeChunk(raw);
    const entry = c && incoming.get(c.transfer_id);
    if (!entry) return;
    entry.file.write(c.offset, c.data).then((result) => result && complete(entry.t, result));
  }

  function complete(t, result) {
    if (incoming.get(t.id)?.t !== t) return;
    incoming.delete(t.id);
    sendControl({ type: 'file_done', transfer_id: t.id, ok: result.ok, reason: result.reason, sha256: result.sha256, path_name: result.ok ? basename(result.path) : undefined });
    const ms = Date.now() - t.startedAt;
    if (result.ok) {
      finish(t, 'done', { path: result.path, done: t.size });
      const resumed = result.resumedFrom ? ` (resumed: ${fmtBytes(result.resumedFrom)} was already here from an interrupted attempt)` : '';
      log(`received ${t.name} (${fmtBytes(t.size)}) from ${t.peer} in ${(ms / 1000).toFixed(1)} s${resumed}`);
      notify(`Received file "${t.name}" (${fmtBytes(t.size)}) from ${t.peer} on ${t.machine}. SHA-256 verified. Saved at ${result.path}${resumed}`,
        { from: t.peer, machine: String(t.machine).replace(/[^\w.-]/g, '_'), event: 'file_received', transfer_id: t.id, verified: 'true' });
    } else {
      finish(t, 'failed', { reason: result.reason });
      log(`file ${t.name} from ${t.peer} failed: ${result.reason}`);
    }
  }

  function stopIncoming(id, reason) {
    const e = incoming.get(id);
    if (!e) return;
    incoming.delete(id);
    e.file.fail(reason);
    finish(e.t, RESUMABLE.has(reason) ? 'interrupted' : 'failed', { reason });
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
    const t = { id: null, dir: 'out', peer: to, name: safeName(basename(path)), path, size: st.size, mtimeMs: st.mtimeMs, sha256: await sha256File(path),
      done: 0, acked: 0, resumedFrom: 0, interruptions: 0, attempts: 0, state: 'offered', firstStartedAt: Date.now(), startedAt: Date.now() };
    const r = await offer(t);
    if (!r.ok) { finish(t, 'failed', { reason: r.reason }); return { ok: false, error: r.error }; }
    return { ok: true, t };
  }

  // One signed offer of t (first try or a resume). Resolves once sending has started
  // or the offer failed; { retry: true } means a later attempt could still work.
  async function offer(t) {
    const st = await stat(t.path).catch(() => null);
    if (!st || st.size !== t.size || st.mtimeMs !== t.mtimeMs) return { ok: false, reason: 'file_changed', error: `${t.path} changed or disappeared since the send started.` };
    const o = { from: name, key_id: keyId, to: t.peer, transfer_id: newTransferId(), name: t.name, size: t.size, sha256: t.sha256, chunk_size: CHUNK_SIZE, ts: Date.now() };
    o.sig = signB64(priv, filePayload(o));
    t.id = o.transfer_id;
    t.state = 'offered';
    outgoing.set(t.id, t);
    const statusP = wait(t.id, 'status', 10_000);
    const answerP = wait(t.id, 'answer', 30_000);
    sendControl({ type: 'file_offer', ...o });
    const status = (await statusP) ?? 'no_answer_from_relay';
    if (status !== 'offered') {
      outgoing.delete(t.id);
      return { ok: false, reason: status, retry: RETRY_STATUS.has(status), error: `Relay refused the transfer: ${status}` };
    }
    const answer = await answerP;
    if (answer?.type !== 'file_accept') {
      outgoing.delete(t.id);
      const reason = answer?.reason ?? 'no_answer_from_recipient';
      if (!answer) sendControl({ type: 'file_abort', transfer_id: t.id, reason });
      return { ok: false, reason, retry: RETRY_STATUS.has(reason) || RESUMABLE.has(reason), error: `${t.peer} did not accept the file: ${reason}` };
    }
    const offset = Number(answer.offset) || 0;
    Object.assign(t, { state: 'sending', startedAt: Date.now(), done: offset, acked: offset });
    if (offset) { t.resumedFrom = offset; log(`${t.peer} already has ${fmtBytes(offset)} of ${t.name}; resuming`); }
    pump(t, t.id).catch((e) => fail(t, `read_error: ${e.message}`));
    return { ok: true };
  }

  async function pump(t, wireId) {
    const fh = await open(t.path, 'r');
    const live = () => t.state === 'sending' && t.id === wireId;
    try {
      const buf = Buffer.allocUnsafe(CHUNK_SIZE);
      while (t.done < t.size && live()) {
        while (t.done - t.acked >= WINDOW_BYTES && live()) {
          const ok = await wait(wireId, 'ack', 120_000);
          if (ok === null && live() && t.done - t.acked >= WINDOW_BYTES) return interrupt(t, 'stalled');
        }
        if (!live()) return;
        if (!dataReady || !data) return interrupt(t, 'data_connection_lost');
        const { bytesRead } = await fh.read(buf, 0, Math.min(CHUNK_SIZE, t.size - t.done), t.done);
        if (!bytesRead) return fail(t, 'file_changed_while_sending');
        data.send(encodeChunk(wireId, t.done, Buffer.from(buf.subarray(0, bytesRead))), { binary: true });
        t.done += bytesRead;
      }
    } finally { await fh.close(); }
    // All bytes sent; the receiver's file_done (after hash check) finishes the transfer.
  }

  // The connection dropped mid-transfer: park it and try again later.
  function interrupt(t, reason) {
    if (!outgoing.has(t.id)) return;
    // Still waiting for answers to the offer: end that wait; offer() decides what's next.
    if (t.state === 'offered') { wake(t.id, 'status', null); wake(t.id, 'answer', null); return; }
    outgoing.delete(t.id);
    wake(t.id, 'ack', null);
    if (controlUp) sendControl({ type: 'file_abort', transfer_id: t.id, reason });
    t.interruptions++;
    t.state = 'interrupted';
    t.reason = reason;
    parked.add(t);
    log(`sending ${t.name} to ${t.peer} interrupted at ${fmtBytes(t.acked)} (${reason}); will resume`);
    scheduleResume(t);
  }

  function scheduleResume(t, delay) {
    clearTimeout(t.timer);
    t.timer = setTimeout(() => resume(t), delay ?? Math.min(RESUME_DELAY_MS * 2 ** t.attempts, 60_000));
  }

  async function resume(t) {
    if (!parked.has(t)) return;
    if (t.attempts >= RESUME_ATTEMPTS || Date.now() - t.firstStartedAt > RESUME_WINDOW_MS) return fail(t, `gave_up_after_${t.attempts}_retries (last: ${t.reason})`);
    if (!controlUp || !dataReady) return scheduleResume(t); // welcome_data reschedules sooner
    t.attempts++;
    parked.delete(t);
    const r = await offer(t);
    if (r.ok) return;
    if (r.retry) { t.state = 'interrupted'; t.reason = r.reason; parked.add(t); return scheduleResume(t); }
    fail(t, r.reason);
  }

  function fail(t, reason) {
    if (t.state === 'done' || t.state === 'failed') return;
    if (t.id && outgoing.has(t.id)) { outgoing.delete(t.id); if (controlUp) sendControl({ type: 'file_abort', transfer_id: t.id, reason }); }
    finish(t, 'failed', { reason });
    notify(`Sending "${t.name}" to ${t.peer} failed: ${reason}.`, { event: 'file_send_failed', transfer_id: t.id ?? 'none' });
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
        const ms = Date.now() - t.firstStartedAt;
        if (m.ok) {
          finish(t, 'done', { remotePath: m.path_name, done: t.size, acked: t.size });
          const extra = t.interruptions ? ` It was interrupted ${t.interruptions} time(s) and resumed from ${fmtBytes(t.resumedFrom)}.` : t.resumedFrom ? ` ${fmtBytes(t.resumedFrom)} was already there from an earlier attempt.` : '';
          notify(`File "${t.name}" (${fmtBytes(t.size)}) was delivered to ${t.peer} and its SHA-256 verified there, in ${(ms / 1000).toFixed(1)} s (${rate(t.size - t.resumedFrom, Date.now() - t.startedAt)}).${extra}`,
            { event: 'file_delivered', to: t.peer, transfer_id: t.id });
        } else {
          finish(t, 'failed', { reason: m.reason });
          notify(`File "${t.name}" did not arrive intact at ${t.peer}: ${m.reason}.`, { event: 'file_send_failed', transfer_id: t.id });
        }
        return;
      }
      case 'file_abort': {
        if (t) {
          if (RESUMABLE.has(m.reason)) interrupt(t, m.reason);
          else { wake(t.id, 'answer', { type: 'file_reject', reason: m.reason }); fail(t, m.reason); }
        }
        stopIncoming(m.transfer_id, m.reason);
        return;
      }
    }
  }

  function summary() {
    const now = Date.now();
    const line = (t) => {
      const pct = t.size ? Math.floor((t.done / t.size) * 100) : 100;
      const arrow = t.dir === 'out' ? `→ ${t.peer}` : `← ${t.peer}`;
      const speed = t.state === 'sending' || t.state === 'receiving' ? `, ${rate(t.done - (t.resumedFrom || 0), now - t.startedAt)}` : '';
      const resumed = t.resumedFrom ? `, resumed from ${fmtBytes(t.resumedFrom)}` : '';
      const extra = t.reason ? ` (${t.reason})` : t.path && t.dir === 'in' ? ` → ${t.path}` : '';
      return `${t.state.padEnd(11)} ${arrow} "${t.name}" ${fmtBytes(t.done)} / ${fmtBytes(t.size)} (${pct}%${speed}${resumed})${extra}${t.id ? `  [${t.id}]` : ''}`;
    };
    const active = [...outgoing.values(), ...parked, ...[...incoming.values()].map((e) => e.t)];
    const rows = [...active.map(line), ...history.slice(-10).reverse().map(line)];
    return rows.length ? rows.join('\n') : 'No file transfers yet.';
  }

  return {
    controlUp() { controlUp = true; openData(); },
    controlDown() {
      controlUp = false;
      data?.terminate();
      for (const t of [...outgoing.values()]) interrupt(t, 'connection_lost');
      for (const id of [...incoming.keys()]) stopIncoming(id, 'connection_lost');
    },
    onControlMessage,
    sendFile,
    summary,
    fmtBytes,
  };
}
