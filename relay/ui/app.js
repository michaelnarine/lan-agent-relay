// Polls /api/status every 3 s and renders it. All data goes in via textContent.
const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) if (k === 'class') n.className = v; else if (k === 'title') n.title = v; else n[k] = v;
  for (const k of kids) n.append(k instanceof Node ? k : document.createTextNode(String(k ?? '')));
  return n;
};
const pill = (kind, text) => el('span', { class: `pill ${kind}` }, text);

function ago(ms, now) {
  if (!ms) return 'never';
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 5) return 'just now';
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}
function duration(ms) {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return h < 48 ? `${h} h ${m % 60} min` : `${Math.floor(h / 24)} days ${h % 24} h`;
}
const bytes = (n) => (n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(2)} GB` : n >= 1024 ** 2 ? `${(n / 1024 ** 2).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const full = (ms) => (ms ? new Date(ms).toLocaleString() : '');

const EVENT_TEXT = {
  connected: ['ok', 'Connected'], disconnected: ['off', 'Disconnected'], replaced: ['warn', 'Reconnected'],
  resent: ['ok', 'Resent waiting messages'], delivered: ['ok', 'Delivered'], queued: ['warn', 'Queued'],
  unknown_recipient: ['warn', 'Unknown recipient'], unknown_key: ['bad', 'Unknown key refused'],
  bad_signature: ['bad', 'Bad signature refused'], refused_non_lan: ['bad', 'Non-LAN refused'], revoked: ['bad', 'Key revoked'],
  forgotten: ['off', 'Session forgotten'],
  transfer_offered: ['off', 'File offered'], transfer_resumed: ['warn', 'File resumed'], transfer_done: ['ok', 'File delivered'],
  transfer_failed: ['bad', 'File failed'], transfer_aborted: ['warn', 'File interrupted'], transfer_rejected: ['bad', 'File refused'],
};
const TRANSFER_STATE = {
  offered: ['off', 'Waiting for receiver'], accepted: ['ok', 'Sending'], done: ['ok', 'Delivered'],
  failed: ['bad', 'Failed'], aborted: ['warn', 'Interrupted'], rejected: ['bad', 'Refused'],
};
function eventDetail(e) {
  switch (e.kind) {
    case 'connected': return `${e.name} (${e.machine}) from ${e.addr}`;
    case 'disconnected': return e.name;
    case 'replaced': return `${e.name} from ${e.addr}, old connection closed`;
    case 'resent': return `${e.count} to ${e.name}`;
    case 'unknown_key': return `key ${e.key_id} from ${e.addr}`;
    case 'bad_signature': return `${e.name} from ${e.addr}`;
    case 'refused_non_lan': return e.addr;
    case 'revoked': return e.name;
    case 'transfer_offered': case 'transfer_done': case 'transfer_failed': case 'transfer_aborted': case 'transfer_rejected': case 'transfer_resumed':
      return `${e.name} (${bytes(e.size)}) ${e.from} → ${e.to}${e.offset ? `, from ${bytes(e.offset)}` : ''}${e.secs != null && e.kind === 'transfer_done' ? ` in ${e.secs} s` : ''}${e.reason ? ` · ${e.reason.replace(/_/g, ' ')}` : ''}`;
    case 'forgotten': return `${e.name}${e.dropped ? ` (${e.dropped} waiting message(s) discarded)` : ''}`;
    default: return e.from ? `${e.from} → ${e.to}${e.hops ? ` (hops ${e.hops})` : ''}` : '';
  }
}

function render(d) {
  const { now, relay } = d;
  $('listen').textContent = relay.listen;
  $('uptime').textContent = duration(now - relay.startedAt);
  $('fp').textContent = relay.fingerprint;

  const online = d.machines.filter((m) => m.online > 0).length;
  const stats = [
    [`${online} / ${d.machines.length}`, 'machines online'],
    [`${d.sessions.filter((s) => s.online).length} / ${d.sessions.length}`, 'sessions online'],
    [relay.delivered, 'delivered'], [relay.queued, 'queued'], [relay.pendingTotal, 'waiting for receipt'],
    [relay.rejected, 'rejected'], [relay.authFailures, 'refused logins'],
  ];
  $('stats').replaceChildren(...stats.map(([v, l]) => el('div', { class: 'stat' }, el('b', {}, v), el('span', {}, l))));

  $('machines').replaceChildren(...(d.machines.length ? d.machines.map((m) => el('article', { class: 'card' },
    el('div', { class: 'top' }, el('span', { class: 'name' }, m.label),
      m.online ? pill('ok', `Online · ${m.online} session${m.online > 1 ? 's' : ''}`) : pill('off', 'Offline')),
    el('dl', {},
      el('dt', {}, 'Last seen'), el('dd', { title: full(m.lastSeen) }, m.online ? 'now' : ago(m.lastSeen, now)),
      el('dt', {}, 'Host'), el('dd', {}, m.hosts.join(', ') || '—'),
      el('dt', {}, 'Address'), el('dd', { class: 'mono' }, m.addrs.join(', ') || '—'),
      el('dt', {}, 'Sessions'), el('dd', {}, `${m.sessions} known`),
      el('dt', {}, 'Key id'), el('dd', { class: 'mono' }, m.key_id)))) : [el('div', { class: 'empty' }, 'No enrolled machines.')]));

  const sessions = [...d.sessions].sort((a, b) => (b.online - a.online) || (b.lastSeen - a.lastSeen));
  $('sessions').replaceChildren(...(sessions.length ? sessions.map((s) => el('tr', {},
    el('td', {}, s.online ? pill('ok', 'Online') : pill('off', 'Offline')),
    el('td', {}, el('strong', {}, s.name)),
    el('td', {}, s.label),
    el('td', {}, s.host),
    el('td', { class: 'mono' }, s.cwd),
    el('td', { title: full(s.online ? s.since : s.lastSeen) }, s.online ? `since ${clock(s.since)}` : ago(s.lastSeen, now)),
    el('td', { class: 'mono' }, s.addr ?? '—'),
    el('td', { class: 'num' }, s.pending ? pill('warn', s.pending) : '0'))) : [el('tr', {}, el('td', { colSpan: 8, class: 'empty' }, 'No sessions have registered yet.'))]));

  const tr = [...d.transfers.active, ...d.transfers.recent];
  $('transfers').replaceChildren(...(tr.length ? tr.map((t) => {
    const [kind, label] = TRANSFER_STATE[t.state] ?? ['off', t.state];
    const pct = t.size ? Math.floor((t.forwarded / t.size) * 100) : 100;
    const end = t.endedAt ?? now;
    const secs = Math.max((end - (t.acceptedAt ?? t.startedAt)) / 1000, 0.001);
    const moved = t.forwarded - (t.resumedFrom || 0);
    const speed = t.acceptedAt && moved > 0 ? `${bytes(moved / secs)}/s` : '—';
    const bar = el('progress', { max: 100, value: pct });
    bar.setAttribute('aria-label', `${pct}%`);
    return el('tr', {},
      el('td', {}, pill(kind, label), t.reason ? el('span', { class: 'sub' }, t.reason.replace(/_/g, ' ')) : ''),
      el('td', {}, el('strong', {}, t.name), el('span', { class: 'sub' }, bytes(t.size))),
      el('td', {}, `${t.from} → ${t.to}`),
      el('td', {}, `${bytes(t.forwarded)} · ${pct}%`, bar, t.resumedFrom ? el('span', { class: 'sub' }, `resumed from ${bytes(t.resumedFrom)}`) : ''),
      el('td', { class: 'num' }, speed),
      el('td', { title: full(t.startedAt) }, clock(t.startedAt), el('span', { class: 'sub' }, t.endedAt ? `took ${duration(t.endedAt - t.startedAt)}` : `running ${duration(now - t.startedAt)}`)));
  }) : [el('tr', {}, el('td', { colSpan: 6, class: 'empty' }, 'No file transfers since the relay started.'))]));

  $('events').replaceChildren(...(d.events.length ? d.events.map((e) => {
    const [kind, label] = EVENT_TEXT[e.kind] ?? (e.kind.startsWith('rejected') ? ['bad', `Rejected: ${e.kind.replace('rejected_', '').replace(/_/g, ' ')}`] : ['off', e.kind]);
    return el('tr', {}, el('td', { class: 'mono', title: full(e.at) }, clock(e.at)), el('td', {}, pill(kind, label)), el('td', {}, eventDetail(e)));
  }) : [el('tr', {}, el('td', { colSpan: 3, class: 'empty' }, 'Nothing yet.'))]));
}

let lastOk = 0;
async function tick() {
  try {
    const r = await fetch('/api/status', { cache: 'no-store' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    render(await r.json());
    lastOk = Date.now();
    $('updated').textContent = `Live · updated ${new Date(lastOk).toLocaleTimeString()}`;
    $('updated').dataset.stale = 'false';
  } catch (e) {
    $('updated').textContent = `Can't reach the relay (${e.message})${lastOk ? ` · last update ${new Date(lastOk).toLocaleTimeString()}` : ''}`;
    $('updated').dataset.stale = 'true';
  }
}
tick();
setInterval(tick, 3000);
