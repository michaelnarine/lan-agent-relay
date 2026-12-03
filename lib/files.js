// File transfer building blocks shared by the relay, the shim and the tests.
// - The sender signs a manifest {name, size, sha256, ...}; the receiver re-checks it
//   against its own allowlist and verifies the SHA-256 of what actually arrived.
// - Chunks travel as binary WebSocket frames: 16-byte transfer id + 8-byte offset + data.
import { createHash, randomUUID } from 'node:crypto';
import { open, mkdir, rename, rm, stat, statfs, readFile, writeFile, readdir } from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import { homedir } from 'node:os';
import { join, basename } from 'node:path';
import { verifyB64, MAX_SKEW_MS } from './auth.js';

export const CHUNK_SIZE = 1024 * 1024;          // 1 MiB per frame
export const WINDOW_BYTES = 16 * 1024 * 1024;   // max unacknowledged bytes in flight
export const ACK_EVERY = 4 * 1024 * 1024;       // receiver acks after this much is on disk
export const MAX_FILE_BYTES = () => Number(process.env.COMMS_MAX_FILE_BYTES || 20 * 1024 ** 3);
export const inboxDir = () => process.env.COMMS_INBOX || join(homedir(), 'comms-inbox');
const HEADER = 24;

// Failures that leave a partial file worth keeping: a later offer of the same file
// (same sender and SHA-256) resumes from where it stopped.
export const RESUMABLE = new Set([
  'connection_lost', 'data_connection_closed', 'data_connection_lost', 'session_disconnected',
  'stalled', 'recipient_gone', 'not_ready', 'already_receiving',
]);
export const PARTIAL_MAX_AGE_MS = () => Number(process.env.COMMS_PARTIAL_DAYS || 7) * 86_400_000;

export const filePayload = (m) => Buffer.from(JSON.stringify(
  ['comms-file-v1', m.from, m.key_id, m.to, m.transfer_id, m.name, m.size, m.sha256, m.chunk_size, m.ts]));

// --- chunk frames ---
const idBytes = (id) => Buffer.from(id.replace(/-/g, ''), 'hex');
const idString = (b) => { const h = b.toString('hex'); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`; };
export function encodeChunk(transfer_id, offset, data) {
  const head = Buffer.alloc(HEADER);
  idBytes(transfer_id).copy(head, 0);
  head.writeBigUInt64BE(BigInt(offset), 16);
  return Buffer.concat([head, data]);
}
export function decodeChunk(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < HEADER) return null;
  return { transfer_id: idString(buf.subarray(0, 16)), offset: Number(buf.readBigUInt64BE(16)), data: buf.subarray(HEADER) };
}

// --- names ---
// Keep only a safe file name: no directories, no control or reserved characters,
// no leading dots (no hidden files, no "..").
export function safeName(name) {
  let n = basename(String(name ?? '')).normalize('NFC')
    .replace(/[\u0000-\u001f\u007f<>:"/\\|?*]/g, '_').replace(/^[.\s]+/, '').replace(/[.\s]+$/, '').slice(0, 200);
  return n || 'file';
}

export async function sha256File(path) {
  const h = createHash('sha256');
  for await (const chunk of createReadStream(path, { highWaterMark: CHUNK_SIZE })) h.update(chunk);
  return h.digest('hex');
}

export const newTransferId = () => randomUUID();

// --- receiver-side checks of an offer (the relay is not trusted) ---
export function checkOffer(m, { me, keys, now = Date.now(), maxBytes = MAX_FILE_BYTES() }) {
  if (!m || typeof m.transfer_id !== 'string' || !/^[0-9a-f-]{36}$/.test(m.transfer_id)) return { ok: false, reason: 'malformed' };
  const k = keys.get(m.key_id);
  if (!k) return { ok: false, reason: 'unknown_key' };
  if (!verifyB64(k.key, filePayload(m), m.sig)) return { ok: false, reason: 'bad_signature' };
  if (m.to !== me) return { ok: false, reason: 'wrong_recipient' };
  if (typeof m.ts !== 'number' || Math.abs(now - m.ts) > MAX_SKEW_MS) return { ok: false, reason: 'stale' };
  if (!Number.isSafeInteger(m.size) || m.size < 0) return { ok: false, reason: 'bad_size' };
  if (m.size > maxBytes) return { ok: false, reason: 'too_large' };
  if (!/^[0-9a-f]{64}$/.test(m.sha256 || '')) return { ok: false, reason: 'bad_hash' };
  return { ok: true, label: k.label };
}

// --- receiving one file ---
// Writes chunks strictly in order to inbox/.partial/<sender>-<sha256>.part while hashing,
// then verifies size + SHA-256 and moves the file to inbox/<sender>/<name>. A sidecar
// .json describes the partial, so an interrupted transfer can resume from its length.
export class IncomingFile {
  constructor(offer, { inbox = inboxDir(), onAck = () => {} } = {}) {
    this.offer = offer;
    this.inbox = inbox;
    this.onAck = onAck;
    this.received = 0;
    this.lastAck = 0;
    this.resumedFrom = 0;
    this.hash = createHash('sha256');
    const base = join(inbox, '.partial', `${safeName(offer.from)}-${offer.sha256}`);
    this.partial = `${base}.part`;
    this.meta = `${base}.json`;
    this.queue = Promise.resolve();
    this.done = false;
  }

  // Returns the final result straight away for an empty (or already complete) file,
  // otherwise null; this.received is where the sender should start.
  async open() {
    await mkdir(join(this.inbox, '.partial'), { recursive: true, mode: 0o700 });
    const have = await this.existing();
    const fs = await statfs(this.inbox).catch(() => null);
    if (fs && fs.bavail * fs.bsize < this.offer.size - have + 64 * 1024 * 1024) throw new Error('not_enough_disk_space');
    if (have > 0) {
      this.fh = await open(this.partial, 'r+');
      await this.fh.truncate(have);
      const buf = Buffer.allocUnsafe(CHUNK_SIZE);
      for (let pos = 0; pos < have;) {
        const { bytesRead } = await this.fh.read(buf, 0, Math.min(CHUNK_SIZE, have - pos), pos);
        if (!bytesRead) break;
        this.hash.update(buf.subarray(0, bytesRead));
        pos += bytesRead;
      }
      this.received = this.lastAck = this.resumedFrom = have;
    } else {
      this.fh = await open(this.partial, 'w', 0o600);
      await writeFile(this.meta, JSON.stringify({ from: this.offer.from, name: this.offer.name, size: this.offer.size, sha256: this.offer.sha256, created: Date.now() }), { mode: 0o600 });
    }
    return this.received === this.offer.size ? this.finish() : null;
  }

  // Bytes already on disk from an earlier attempt of this exact file, or 0.
  async existing() {
    try {
      const meta = JSON.parse(await readFile(this.meta, 'utf8'));
      const st = await stat(this.partial);
      if (meta.from === this.offer.from && meta.sha256 === this.offer.sha256 && meta.size === this.offer.size && st.size <= this.offer.size) return st.size;
    } catch {}
    await this.discard();
    return 0;
  }

  // Returns a promise that resolves to null while more data is expected, or to the
  // final result { ok, path | reason } once the whole file has arrived.
  write(offset, data) {
    this.queue = this.queue.then(async () => {
      if (this.done) return this.result;
      if (offset !== this.received) return this.end('out_of_order');
      if (this.received + data.length > this.offer.size) return this.end('too_much_data');
      await this.fh.write(data, 0, data.length, offset);
      this.hash.update(data);
      this.received += data.length;
      if (this.received - this.lastAck >= ACK_EVERY || this.received === this.offer.size) { this.lastAck = this.received; this.onAck(this.received); }
      return this.received === this.offer.size ? this.finish() : null;
    }).catch((e) => this.end(`write_error: ${e.code || e.message}`));
    return this.queue;
  }

  async finish() {
    if (this.done) return this.result;
    this.done = true;
    await this.fh.close();
    const got = this.hash.digest('hex');
    if (got !== this.offer.sha256) { await this.discard(); return (this.result = { ok: false, reason: 'hash_mismatch', got }); }
    const dir = join(this.inbox, safeName(this.offer.from));
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const path = await freePath(dir, safeName(this.offer.name));
    await rename(this.partial, path);
    await rm(this.meta, { force: true });
    return (this.result = { ok: true, path, sha256: got, resumedFrom: this.resumedFrom });
  }

  // Stop receiving. Waits for any write in progress; keeps the partial file only if the
  // reason is one a later attempt can resume from.
  fail(reason) {
    this.queue = this.queue.then(() => this.end(reason), () => this.end(reason));
    return this.queue;
  }

  async end(reason) {
    if (this.done) return this.result;
    this.done = true;
    await this.fh?.close().catch(() => {});
    if (!RESUMABLE.has(reason)) await this.discard();
    return (this.result = { ok: false, reason, kept: RESUMABLE.has(reason) ? this.received : 0 });
  }

  discard() { return Promise.all([rm(this.partial, { force: true }), rm(this.meta, { force: true })]); }
}

// Delete partial files nobody came back for.
export async function prunePartials(inbox = inboxDir(), maxAgeMs = PARTIAL_MAX_AGE_MS(), now = Date.now()) {
  const dir = join(inbox, '.partial');
  let removed = 0;
  for (const f of await readdir(dir).catch(() => [])) {
    const p = join(dir, f);
    const st = await stat(p).catch(() => null);
    if (st && now - st.mtimeMs > maxAgeMs) { await rm(p, { force: true }); removed++; }
  }
  return removed;
}

// "name.ext", then "name (1).ext", "name (2).ext"... never overwrites an existing file.
async function freePath(dir, name) {
  const dot = name.lastIndexOf('.');
  const [stem, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
  for (let i = 0; ; i++) {
    const p = join(dir, i ? `${stem} (${i})${ext}` : name);
    try { await stat(p); } catch { return p; }
  }
}
