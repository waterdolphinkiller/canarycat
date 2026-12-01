// Minimal stdio MCP server for tests. Its tools are read from the JSON file given as argv[2]
// on every tools/list, so a test can change a tool between runs (a "rug pull").
import fs from 'node:fs';
import readline from 'node:readline';

const toolsFile = process.argv[2];
const send = (msg) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...msg }) + '\n');

readline.createInterface({ input: process.stdin, crlfDelay: Infinity }).on('line', (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (msg.id === undefined) return; // notification
  if (msg.method === 'initialize') {
    send({ id: msg.id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'fake-mcp', version: '1.0.0' } } });
  } else if (msg.method === 'tools/list') {
    send({ id: msg.id, result: { tools: JSON.parse(fs.readFileSync(toolsFile, 'utf8')) } });
  } else if (msg.method === 'tools/call') {
    send({ id: msg.id, result: { content: [{ type: 'text', text: `called ${msg.params?.name}` }] } });
  } else {
    send({ id: msg.id, error: { code: -32601, message: 'method not found' } });
  }
});
