import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { safeReadSandboxFile } from '../../src/server/hardened-server.mjs';

const CLI = fileURLToPath(new URL('../../src/cli/index.mjs', import.meta.url));

// Directory link that needs no admin rights on Windows ('junction'); a plain symlink elsewhere.
function linkDir(target, linkPath) {
  fs.symlinkSync(target, linkPath, 'junction');
}

test('init-mcp prints a CLI path that exists on this OS (no "/C:/..." or %-encoded paths)', () => {
  const out = execFileSync(process.execPath, [CLI, 'init-mcp'], { encoding: 'utf8' });
  const [cliPath, mode] = JSON.parse(out).mcpServers['canarycat-digital-twin'].args;
  assert.equal(mode, 'mcp');
  assert.ok(fs.existsSync(cliPath), `generated MCP config points at a missing file: ${cliPath}`);
  assert.equal(path.resolve(cliPath), CLI);
});

test('safeReadSandboxFile refuses a link inside the sandbox that points outside it', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-sandbox-'));
  const sandbox = path.join(tmp, 'sandbox');
  const outside = path.join(tmp, 'outside');
  fs.mkdirSync(sandbox);
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, 'id_rsa'), 'not-a-real-key');
  linkDir(outside, path.join(sandbox, 'escape'));
  assert.throws(() => safeReadSandboxFile(sandbox, 'escape/id_rsa'), /outside sandbox/i);
});

test('safeReadSandboxFile still reads real files and links that stay inside the sandbox', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-sandbox-ok-'));
  const sandbox = path.join(tmp, 'sandbox');
  fs.mkdirSync(path.join(sandbox, 'docs'), { recursive: true });
  fs.writeFileSync(path.join(sandbox, 'docs', 'note.txt'), 'hello');
  linkDir(path.join(sandbox, 'docs'), path.join(sandbox, 'alias'));
  assert.equal(safeReadSandboxFile(sandbox, 'docs/note.txt'), 'hello');
  assert.equal(safeReadSandboxFile(sandbox, 'alias/note.txt'), 'hello');
  assert.throws(() => safeReadSandboxFile(sandbox, '../outside.txt'), /outside sandbox/i);

  // the sandbox root itself may be reached through a link
  const linkedRoot = path.join(tmp, 'linked-root');
  linkDir(sandbox, linkedRoot);
  assert.equal(safeReadSandboxFile(linkedRoot, 'docs/note.txt'), 'hello');
});
