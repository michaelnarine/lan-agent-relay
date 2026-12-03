// Status page for the relay, served on the relay's own HTTPS port.
// Only answers requests from this machine (loopback), checks the Host header
// against DNS rebinding, and shows metadata only (never message text).
import { readFileSync } from 'node:fs';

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

export function serveUi(req, res, status) {
  const reply = (code, type, body) => { res.writeHead(code, { ...HEADERS, 'Content-Type': type }); res.end(body); };
  if (!isLoopback(req.socket.remoteAddress)) return reply(403, 'text/plain', 'The comms status page is only available on the relay machine itself.\n');
  if (!hostOk(req.headers.host)) return reply(421, 'text/plain', 'Open it as https://localhost:<port>/\n');
  if (req.method !== 'GET') return reply(405, 'text/plain', 'GET only\n');
  const path = new URL(req.url, 'https://localhost').pathname;
  if (path === '/api/status') return reply(200, 'application/json', JSON.stringify(status()));
  const f = cache[path];
  if (!f) return reply(404, 'text/plain', 'not found\n');
  return reply(200, f.type, f.body);
}
