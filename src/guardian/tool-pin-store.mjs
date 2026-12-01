import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * MCP tool lockfile — the package-lock.json of MCP tools.
 *
 * Every tool an MCP server advertises (name, description, input schema, annotations) is pinned
 * by SHA-256 in a JSON lockfile that survives restarts. A tool whose definition changes later
 * (a "rug pull") or that appears without approval in strict mode is parked under `pending`
 * until a human reviews it with `canarycat pins diff` and approves it with `canarycat pins approve`.
 *
 * Default location: ~/.canarycat/mcp-tools.lock.json (shared by every MCP client on the machine).
 * Projects can commit their own lockfile and check it in CI with `canarycat pins verify`.
 */
export const DEFAULT_LOCK_FILE = path.join(os.homedir(), '.canarycat', 'mcp-tools.lock.json');

/** Stable SHA-256 of the parts of a tool definition the model actually sees. */
export function hashToolDefinition(def) {
  return crypto.createHash('sha256').update(JSON.stringify({
    name: def?.name,
    description: def?.description,
    inputSchema: def?.inputSchema,
    annotations: stripFirewallAnnotations(def?.annotations)
  })).digest('hex');
}

function stripFirewallAnnotations(annotations) {
  if (!annotations || typeof annotations !== 'object') return {};
  const { driftDetected, poisonedDescription, firewallQuarantined, unapproved, ...rest } = annotations;
  return rest;
}

/** Readable server id for a wrapped command when no --name is given. */
export function serverIdFor(command, args = []) {
  return [path.basename(String(command)), ...args.map(String)].join(' ').trim() || 'unnamed-server';
}

function snapshot(def, hash, stampKey) {
  return {
    hash,
    description: String(def?.description ?? ''),
    inputSchema: def?.inputSchema ?? null,
    [stampKey]: new Date().toISOString()
  };
}

export class ToolPinStore {
  /** @param {string} [file] */
  constructor(file = DEFAULT_LOCK_FILE) {
    this.file = path.resolve(file);
    this.data = this.#load();
    this.dirty = false;
  }

  #load() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (parsed && typeof parsed === 'object' && parsed.servers && typeof parsed.servers === 'object') {
        return { version: 1, ...parsed };
      }
    } catch (err) {
      if (err.code !== 'ENOENT') throw new Error(`Cannot read MCP lockfile ${this.file}: ${err.message}`);
    }
    return { version: 1, servers: {} };
  }

  #server(serverId) {
    const id = String(serverId);
    if (!this.data.servers[id]) this.data.servers[id] = { pinned: {}, pending: {} };
    const s = this.data.servers[id];
    s.pinned ||= {};
    s.pending ||= {};
    return s;
  }

  /**
   * Compare one advertised tool with the lockfile.
   * @returns {{ status: 'ok'|'pinned'|'changed'|'unapproved', previous?: object }}
   *   ok = matches the pin; pinned = first sight, trusted and pinned now (trust-on-first-use);
   *   changed = differs from the pin (rug pull); unapproved = first sight in strict mode.
   */
  check(serverId, def, { strict = false } = {}) {
    const s = this.#server(serverId);
    const name = String(def?.name ?? '');
    const hash = hashToolDefinition(def);
    const pin = s.pinned[name];

    if (pin && pin.hash === hash) {
      if (s.pending[name]) {
        delete s.pending[name];
        this.dirty = true;
      }
      return { status: 'ok' };
    }
    if (!pin && !strict) {
      s.pinned[name] = snapshot(def, hash, 'pinnedAt');
      delete s.pending[name];
      this.dirty = true;
      return { status: 'pinned' };
    }
    const prevPending = s.pending[name];
    if (!prevPending || prevPending.hash !== hash) {
      s.pending[name] = { ...snapshot(def, hash, 'seenAt'), kind: pin ? 'changed' : 'new' };
      this.dirty = true;
    }
    return pin ? { status: 'changed', previous: pin } : { status: 'unapproved' };
  }

  /** Approve pending tools. Returns the names approved. */
  approve(serverId, toolName = null) {
    const s = this.data.servers[String(serverId)];
    if (!s) return [];
    const names = toolName ? [toolName].filter((n) => s.pending?.[n]) : Object.keys(s.pending || {});
    for (const n of names) {
      const { kind, seenAt, ...entry } = s.pending[n];
      s.pinned[n] = { ...entry, pinnedAt: new Date().toISOString() };
      delete s.pending[n];
    }
    if (names.length) this.dirty = true;
    return names;
  }

  /** Forget a server (or everything). Returns true when something was removed. */
  reset(serverId = null) {
    if (serverId === null) {
      const had = Object.keys(this.data.servers).length > 0;
      this.data.servers = {};
      this.dirty ||= had;
      return had;
    }
    const had = Boolean(this.data.servers[String(serverId)]);
    delete this.data.servers[String(serverId)];
    this.dirty ||= had;
    return had;
  }

  /** Tools pinned for a server whose names were not advertised this time. */
  missing(serverId, advertisedNames) {
    const s = this.data.servers[String(serverId)];
    if (!s) return [];
    const seen = new Set(advertisedNames);
    return Object.keys(s.pinned || {}).filter((n) => !seen.has(n));
  }

  list() {
    const rows = [];
    for (const [server, s] of Object.entries(this.data.servers)) {
      for (const [tool, p] of Object.entries(s.pinned || {})) rows.push({ server, tool, state: 'pinned', hash: p.hash.slice(0, 12), at: p.pinnedAt });
      for (const [tool, p] of Object.entries(s.pending || {})) rows.push({ server, tool, state: `pending:${p.kind}`, hash: p.hash.slice(0, 12), at: p.seenAt });
    }
    return rows;
  }

  /** Pending changes with before/after text for review. */
  pending(serverId = null) {
    const out = [];
    for (const [server, s] of Object.entries(this.data.servers)) {
      if (serverId !== null && server !== String(serverId)) continue;
      for (const [tool, p] of Object.entries(s.pending || {})) {
        const before = s.pinned?.[tool];
        out.push({
          server,
          tool,
          kind: p.kind,
          seenAt: p.seenAt,
          before: before ? { description: before.description, inputSchema: before.inputSchema } : null,
          after: { description: p.description, inputSchema: p.inputSchema }
        });
      }
    }
    return out;
  }

  save() {
    if (!this.dirty) return false;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, this.file);
    this.dirty = false;
    return true;
  }
}

/** Line-by-line before/after view of a changed description (no external diff library). */
export function describeChange(before, after) {
  const a = String(before ?? '').split(/\r?\n/);
  const b = String(after ?? '').split(/\r?\n/);
  const lines = [];
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max; i++) {
    if (a[i] === b[i]) {
      if (a[i] !== undefined) lines.push(`  ${a[i]}`);
      continue;
    }
    if (a[i] !== undefined) lines.push(`- ${a[i]}`);
    if (b[i] !== undefined) lines.push(`+ ${b[i]}`);
  }
  return lines.join('\n');
}
