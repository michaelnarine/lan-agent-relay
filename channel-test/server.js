// Minimal channel test server for the "comms" project.
// Claude Code launches this over stdio. It listens on 127.0.0.1:<PORT>, and each
// POST body it receives is pushed into the session as a channel notification.
// When Claude calls the `reply` tool, the text is appended to replies.log.
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { createServer } from 'node:http';
import { appendFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const PORT = Number(process.env.CHANTEST_PORT || 8789);
const here = dirname(fileURLToPath(import.meta.url));
const log = (file, line) => appendFileSync(join(here, file), `${new Date().toISOString()} ${line}\n`);

const mcp = new Server(
  { name: 'chantest', version: '0.0.1' },
  {
    capabilities: { tools: {}, experimental: { 'claude/channel': {} } },
    instructions:
      'Events from chantest arrive as <channel source="chantest" ...>. ' +
      'Anything you want the sender to see must go through the reply tool.',
  },
);

mcp.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [{
    name: 'reply',
    description: 'Send a message back to the chantest channel.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
  }],
}));

mcp.setRequestHandler(CallToolRequestSchema, async (req) => {
  if (req.params.name === 'reply') {
    log('replies.log', String(req.params.arguments?.text ?? ''));
    return { content: [{ type: 'text', text: 'sent' }] };
  }
  return { content: [{ type: 'text', text: 'unknown tool' }], isError: true };
});

await mcp.connect(new StdioServerTransport());
log('server.log', `connected, listening on 127.0.0.1:${PORT}`);

createServer((req, res) => {
  if (req.method !== 'POST') { res.writeHead(405).end(); return; }
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', async () => {
    try {
      await mcp.notification({
        method: 'notifications/claude/channel',
        params: { content: body, meta: { sender: 'chantest_cli' } },
      });
      log('server.log', `pushed: ${body}`);
      res.writeHead(200).end('pushed\n');
    } catch (e) {
      log('server.log', `push failed: ${e}`);
      res.writeHead(500).end(String(e) + '\n');
    }
  });
}).listen(PORT, '127.0.0.1');
