// Persistent relay state in SQLite (node:sqlite, no native dependency).
// - known:   every session name ever registered, and the machine key that owns it
// - pending: messages not yet confirmed received by their recipient (at-least-once
//            delivery; receivers drop duplicates by msg_id)
import { DatabaseSync } from 'node:sqlite';

export function openStore(file) {
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 2000;
    CREATE TABLE IF NOT EXISTS known (
      name TEXT PRIMARY KEY, key_id TEXT NOT NULL, machine TEXT, cwd TEXT, last_seen INTEGER
    );
    CREATE TABLE IF NOT EXISTS pending (
      msg_id TEXT PRIMARY KEY, recipient TEXT NOT NULL, ts INTEGER NOT NULL, payload TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS pending_recipient ON pending (recipient, ts);
  `);
  const q = {
    allKnown: db.prepare('SELECT name, key_id, machine, cwd, last_seen FROM known'),
    upsertKnown: db.prepare(`INSERT INTO known (name, key_id, machine, cwd, last_seen) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(name) DO UPDATE SET key_id = excluded.key_id, machine = excluded.machine, cwd = excluded.cwd, last_seen = excluded.last_seen`),
    touch: db.prepare('UPDATE known SET last_seen = ? WHERE name = ?'),
    deleteKnown: db.prepare('DELETE FROM known WHERE name = ?'),
    add: db.prepare('INSERT OR IGNORE INTO pending (msg_id, recipient, ts, payload) VALUES (?, ?, ?, ?)'),
    count: db.prepare('SELECT COUNT(*) AS n FROM pending WHERE recipient = ?'),
    forRecipient: db.prepare('SELECT payload FROM pending WHERE recipient = ? ORDER BY ts'),
    remove: db.prepare('DELETE FROM pending WHERE msg_id = ? AND recipient = ?'),
    removeRecipient: db.prepare('DELETE FROM pending WHERE recipient = ?'),
    purge: db.prepare('DELETE FROM pending WHERE ts < ?'),
  };
  return {
    loadKnown: () => new Map(q.allKnown.all().map((r) => [r.name, { key_id: r.key_id, machine: r.machine, cwd: r.cwd, lastSeen: r.last_seen }])),
    saveKnown: (name, k) => q.upsertKnown.run(name, k.key_id, k.machine, k.cwd, k.lastSeen),
    touch: (name, t) => q.touch.run(t, name),
    forget: (name) => { q.deleteKnown.run(name); q.removeRecipient.run(name); },
    addPending: (d) => q.add.run(d.msg_id, d.to, d.ts, JSON.stringify(d)).changes > 0,
    pendingCount: (name) => Number(q.count.get(name).n),
    pendingFor: (name) => q.forRecipient.all(name).map((r) => JSON.parse(r.payload)),
    confirm: (msg_id, name) => q.remove.run(msg_id, name).changes > 0,
    purgeOlderThan: (t) => Number(q.purge.run(t).changes),
    close: () => db.close(),
  };
}
