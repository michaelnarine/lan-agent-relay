// Status page for the relay, served on the relay's own HTTPS port.
// Only answers requests from this machine (loopback), checks the Host header
// against DNS rebinding, and shows metadata only (never message text).
import { readFileSync } from 'node:fs';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
};
const cache = Object.fromEntries(Object.entries(FILES).map(([p, [file, type]]) =>
  [p, { body: readFileSync(new URL(`./ui/${file}`, import.meta.url)), type }]));

const HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

export const isLoopback = (addr = '') => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(addr);
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const hostOk = (host = '') => LOCAL_HOSTS.has(host.replace(/:\d+$/, '').toLowerCase());

// `admin` = { token, forget(name) }: POST /api/forget needs `Authorization: Bearer <token>`.
// The token file is readable only by the relay's user, and browsers can't attach it
// cross-site, so a web page can't trigger admin actions.
export function serveUi(req, res, status, admin) {
  const reply = (code, type, body) => { res.writeHead(code, { ...HEADERS, 'Content-Type': type }); res.end(body); };
  if (!isLoopback(req.socket.remoteAddress)) return reply(403, 'text/plain', 'The comms status page is only available on the relay machine itself.\n');
  if (!hostOk(req.headers.host)) return reply(421, 'text/plain', 'Open it as https://localhost:<port>/\n');
  const path = new URL(req.url, 'https://localhost').pathname;
  if (req.method === 'POST' && path === '/api/forget') return handleForget(req, admin, reply);
  if (req.method !== 'GET') return reply(405, 'text/plain', 'GET only\n');
  if (path === '/api/status') return reply(200, 'application/json', JSON.stringify(status()));
  const f = cache[path];
  if (!f) return reply(404, 'text/plain', 'not found\n');
  return reply(200, f.type, f.body);
}

function handleForget(req, admin, reply) {
  const given = /^Bearer (\S+)$/.exec(req.headers.authorization || '')?.[1] || '';
  const a = createHash('sha256').update(given).digest();
  const b = createHash('sha256').update(admin?.token || randomBytes(16)).digest();
  if (!admin || !given || !timingSafeEqual(a, b)) return reply(401, 'text/plain', 'admin token required\n');
  let body = '';
  req.on('data', (c) => { body += c; if (body.length > 10_000) req.destroy(); });
  req.on('end', () => {
    let names;
    try { names = JSON.parse(body).names; } catch { return reply(400, 'text/plain', 'bad json\n'); }
    if (!Array.isArray(names) || !names.every((n) => typeof n === 'string')) return reply(400, 'text/plain', 'names must be a list of strings\n');
    return reply(200, 'application/json', JSON.stringify({ results: names.map((n) => admin.forget(n)) }));
  });
}
