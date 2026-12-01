import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { scanSkillContent } from '../scanner/skill-scanner.mjs';

/**
 * `canarycat pins verify` — start every server in an MCP client config, read its tools,
 * and compare them with the lockfile. Meant for CI: exit code 1 when a tool changed,
 * looks poisoned, or (in strict mode) is not approved yet.
 */

const PROTOCOL_VERSION = '2024-11-05';

/** Undo `canarycat wrap [--name X] [--lock F] [--strict] -- <real command>` so we query the real server. */
export function unwrapServerEntry(name, entry) {
  const command = String(entry?.command ?? '');
  const args = Array.isArray(entry?.args) ? entry.args.map(String) : [];
  const wrapIdx = args.indexOf('wrap');
  const sepIdx = args.indexOf('--');
  const isCanaryCat = /canarycat/i.test(command) || args.slice(0, Math.max(wrapIdx, 0) + 1).some((a) => /canarycat/i.test(a));
  if (isCanaryCat && wrapIdx !== -1 && sepIdx > wrapIdx && sepIdx + 1 < args.length) {
    const nameIdx = args.indexOf('--name');
    const id = nameIdx !== -1 && nameIdx < sepIdx ? args[nameIdx + 1] : name;
    return { id, command: args[sepIdx + 1], args: args.slice(sepIdx + 2), env: entry.env || {} };
  }
  return { id: name, command, args, env: entry?.env || {} };
}

function spawnServer({ command, args, env }) {
  const base = path.basename(command).toLowerCase();
  // On Windows, npx/uvx/etc. are .cmd shims that only start through a shell.
  const useShell = process.platform === 'win32' && !/^node(\.exe)?$/.test(base) && !base.endsWith('.exe');
  const quote = (s) => (/[\s"&|<>^]/.test(s) ? `"${s.replace(/"/g, '\\"')}"` : s);
  return useShell
    ? spawn([command, ...args].map(quote).join(' '), { shell: true, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, ...env } })
    : spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, ...env } });
}

/**
 * Start one stdio MCP server, run initialize + tools/list (following nextCursor pages), then stop it.
 * @returns {Promise<object[]>} the advertised tools
 */
export function listServerTools(server, { timeoutMs = 20000 } = {}) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawnServer(server);
    } catch (err) {
      reject(err);
      return;
    }
    const tools = [];
    let nextId = 1;
    let stderr = '';
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { child.stdin.end(); } catch {}
      try { child.kill(); } catch {}
      err ? reject(err) : resolve(value);
    };
    const send = (msg) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...msg }) + '\n');
    const requestTools = (cursor) => send({ id: ++nextId, method: 'tools/list', params: cursor ? { cursor } : {} });
    const timer = setTimeout(() => finish(new Error(`timed out after ${timeoutMs} ms${stderr ? `: ${stderr.trim().slice(-300)}` : ''}`)), timeoutMs);

    child.on('error', (err) => finish(err));
    // 'close' (not 'exit') fires after stdout is drained, so a reply printed just before exiting is still read.
    child.on('close', (code) => finish(new Error(`server exited (code ${code}) before listing tools${stderr ? `: ${stderr.trim().slice(-300)}` : ''}`)));
    child.stderr.on('data', (d) => { stderr += d; });
    readline.createInterface({ input: child.stdout, crlfDelay: Infinity }).on('line', (line) => {
      let msg;
      try { msg = JSON.parse(line); } catch { return; }
      if (msg.id === 1) {
        if (msg.error) return finish(new Error(`initialize failed: ${msg.error.message}`));
        send({ method: 'notifications/initialized' });
        requestTools();
        return;
      }
      if (msg.id === nextId && (msg.result || msg.error)) {
        if (msg.error) return finish(new Error(`tools/list failed: ${msg.error.message}`));
        tools.push(...(msg.result.tools || []));
        if (msg.result.nextCursor) requestTools(msg.result.nextCursor);
        else finish(null, tools);
      }
    });
    send({ id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'canarycat-pins-verify', version: '1' } } });
  });
}

/**
 * Verify every server of an MCP client config against the lockfile.
 * @param {{ mcpServers?: Record<string, any> }} config
 * @param {import('./tool-pin-store.mjs').ToolPinStore} store
 * @param {{ strict?: boolean, update?: boolean, timeoutMs?: number, only?: string[] }} [options]
 *   strict: tools missing from the lockfile fail the check (default true: CI should be explicit).
 *   update: pin tools seen for the first time and save the lockfile (changes stay pending).
 */
export async function verifyMcpConfig(config, store, { strict = true, update = false, timeoutMs = 20000, only = [] } = {}) {
  const servers = Object.entries(config?.mcpServers || {}).filter(([name]) => !only.length || only.includes(name));
  const reports = [];
  for (const [name, entry] of servers) {
    const target = unwrapServerEntry(name, entry);
    const report = { server: target.id, ok: true, tools: 0, new: [], changed: [], poisoned: [], missing: [], error: null };
    try {
      const tools = await listServerTools(target, { timeoutMs });
      report.tools = tools.length;
      for (const t of tools) {
        const pin = store.check(target.id, t, { strict: update ? false : strict });
        if (pin.status === 'changed') report.changed.push(t.name);
        if (pin.status === 'unapproved') report.new.push(t.name);
        if (pin.status === 'pinned' && !update) report.new.push(t.name);
        const scan = scanSkillContent(String(t.description || ''), `mcp:${t.name}`);
        if (scan.verdict === 'BLOCK') report.poisoned.push({ tool: t.name, rules: scan.findings.map((f) => f.ruleId) });
      }
      report.missing = store.missing(target.id, tools.map((t) => t.name));
    } catch (err) {
      report.error = err.message;
    }
    report.ok = !report.error && report.changed.length === 0 && report.poisoned.length === 0 && (!strict || update || report.new.length === 0);
    reports.push(report);
  }
  if (update) store.save();
  return { ok: reports.every((r) => r.ok), lockfile: store.file, servers: reports };
}
