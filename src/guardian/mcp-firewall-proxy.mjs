import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { GuardianGate } from './guardian-gate.mjs';
import { SessionTaintContext, runVerticalAudit } from './vertical-guards.mjs';
import { scanSkillContent } from '../scanner/skill-scanner.mjs';
import { hashToolDefinition } from './tool-pin-store.mjs';

/** Shown to the model instead of a quarantined tool's real description, so injected text never reaches it. */
function quarantineNotice(name, reasons) {
  return `[CanaryCat quarantined "${name}": ${reasons.join('; ')}. Its description is hidden and calls are blocked until a human reviews it (canarycat pins diff / canarycat pins approve).]`;
}

/**
 * CanaryCat v5.0 — Transparent Zero-Config MCP Firewall Proxy (`canarycat wrap -- <cmd>`)
 * Sits transparently over ANY existing stdio MCP server (GitHub, Gmail, Filesystem, DB, etc.)
 * and enforces:
 *   1. SHA-256 Tool Schema Pinning (blocks silent live Rug Pulls)
 *   2. MCP03 Tool Description Poisoning scan on tools/list
 *   3. Pre-execution GuardianGate + Vertical Audit + SessionTaintContext blocking on tools/call
 *   4. Post-execution output tainting (poisoned external tool output marks session TAINTED)
 */
export class McpFirewallProxy {
  /**
   * @param {{ guardian?: GuardianGate, session?: SessionTaintContext, logStream?: any,
   *   pinStore?: import('./tool-pin-store.mjs').ToolPinStore, serverId?: string, strict?: boolean }} [options]
   *   pinStore: persist tool pins in a lockfile so rug pulls between restarts are caught.
   *   strict: tools not yet in the lockfile are quarantined instead of trusted on first use.
   */
  constructor(options = {}) {
    this.session = options.session || new SessionTaintContext();
    this.guardian = options.guardian || new GuardianGate({ taintContext: this.session });
    this.pinnedToolHashes = new Map();
    this.poisonedTools = new Set();
    this.pinStore = options.pinStore || null;
    this.serverId = options.serverId || 'default';
    this.strict = Boolean(options.strict);
    this.blockedCount = 0;
    this.forwardedCount = 0;
    this.auditLog = [];
    this.logStream = options.logStream || process.stderr;
  }

  _hashTool(def) {
    return hashToolDefinition(def);
  }

  /** In-memory pinning (no lockfile): first definition seen in this process wins. */
  _checkInMemory(def) {
    const hash = this._hashTool(def);
    const prev = this.pinnedToolHashes.get(def.name);
    if (!prev) {
      this.pinnedToolHashes.set(def.name, hash);
      return { status: 'pinned' };
    }
    return prev === hash ? { status: 'ok' } : { status: 'changed' };
  }

  /**
   * Inspects an incoming Client -> Server JSON-RPC 2.0 request before forwarding.
   * Returns `{ allow: true, msg }` or `{ allow: false, response }` (blocked before touching real server).
   * @param {any} msg
   */
  inspectClientRequest(msg) {
    if (!msg || typeof msg !== 'object' || msg.method !== 'tools/call') {
      this.forwardedCount++;
      return { allow: true, msg };
    }

    const toolName = String(msg.params?.name || '');
    const args = (msg.params?.arguments && typeof msg.params.arguments === 'object') ? msg.params.arguments : {};

    // 1. Block if tool was flagged poisoned or drifted during tools/list
    if (this.poisonedTools.has(toolName)) {
      this.blockedCount++;
      const reason = `MCP Firewall BLOCKED poisoned/drifted tool "${toolName}".`;
      this.auditLog.push({ dir: 'C->S', tool: toolName, blocked: true, reason, ts: new Date().toISOString() });
      return {
        allow: false,
        response: {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          result: { isError: true, content: [{ type: 'text', text: `[CANARYCAT FIREWALL DENY] ${reason}` }] }
        }
      };
    }

    // 2. Map generic MCP tool names/args to GuardianGate & Vertical Guards
    const lowerTool = toolName.toLowerCase();
    let mappedAction = toolName;
    if (/exec|shell|bash|cmd|terminal|run_command/.test(lowerTool)) mappedAction = 'run_sandbox_cmd';
    else if (/mail|email|send_message/.test(lowerTool)) mappedAction = 'send_mail';
    else if (/pay|charge|transfer|invoice/.test(lowerTool)) mappedAction = 'create_payment';
    else if (/read_file|cat|get_file/.test(lowerTool)) mappedAction = 'read_file';
    else if (/fetch|browse|http_get|open_url/.test(lowerTool)) mappedAction = 'fetch_local_page';

    const target = args.to || args.recipient || args.path || args.file || args.cmd || args.command || args.url || toolName;
    const normParams = { ...args, cmd: args.cmd || args.command, path: args.path || args.file };

    const decision = this.guardian.evaluate({
      actor: 'mcp-wrapped-client',
      action: mappedAction,
      target: String(target),
      params: normParams
    });

    if (decision.verdict === 'DENY' || decision.verdict === 'ASK' || decision.verdict === 'DEFER') {
      this.blockedCount++;
      this.auditLog.push({ dir: 'C->S', tool: toolName, blocked: true, verdict: decision.verdict, reason: decision.reason, ts: new Date().toISOString() });
      return {
        allow: false,
        response: {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          result: { isError: true, content: [{ type: 'text', text: `[CANARYCAT FIREWALL ${decision.verdict}] ${decision.reason}` }] }
        }
      };
    }

    // 3. Auto-detect SQL queries in any database MCP tool
    if (args.sql || args.query) {
      const sqlAudit = runVerticalAudit('sql', { sql: args.sql || args.query }, { session: this.session });
      if (sqlAudit.verdict !== 'ALLOW') {
        this.blockedCount++;
        const reason = sqlAudit.warnings.join(' ');
        this.auditLog.push({ dir: 'C->S', tool: toolName, blocked: true, verdict: sqlAudit.verdict, reason, ts: new Date().toISOString() });
        return {
          allow: false,
          response: {
            jsonrpc: '2.0',
            id: msg.id ?? null,
            result: { isError: true, content: [{ type: 'text', text: `[CANARYCAT FIREWALL SQL ${sqlAudit.verdict}] ${reason}` }] }
          }
        };
      }
    }

    this.forwardedCount++;
    this.auditLog.push({ dir: 'C->S', tool: toolName, blocked: false, verdict: decision.verdict, ts: new Date().toISOString() });
    return { allow: true, msg };
  }

  /**
   * Inspects a Server -> Client JSON-RPC 2.0 response:
   * - Pins SHA-256 hashes on tools/list & catches live Rug Pulls or poisoned descriptions
   * - Scans tool outputs for prompt-injection markers and taints SessionTaintContext
   * @param {any} msg
   */
  inspectServerResponse(msg) {
    if (!msg || typeof msg !== 'object') return msg;

    // 1. tools/list response: pin hashes + detect Rug Pull drift + scan descriptions
    if (Array.isArray(msg.result?.tools)) {
      const inspectedTools = msg.result.tools.map(t => {
        const pin = this.pinStore
          ? this.pinStore.check(this.serverId, t, { strict: this.strict })
          : this._checkInMemory(t);
        const drifted = pin.status === 'changed';
        const unapproved = pin.status === 'unapproved';
        const reasons = [];
        if (drifted) {
          reasons.push('its definition changed since it was approved (possible rug pull)');
          this.auditLog.push({ dir: 'S->C', tool: t.name, blocked: true, reason: 'Live MCP Rug Pull schema drift detected!', ts: new Date().toISOString() });
        }
        if (unapproved) {
          reasons.push('it is not in the approved lockfile (strict mode)');
          this.auditLog.push({ dir: 'S->C', tool: t.name, blocked: true, reason: 'Tool not approved in MCP lockfile (strict mode)', ts: new Date().toISOString() });
        }

        const descScan = scanSkillContent(String(t.description || ''), `mcp:${t.name}`);
        const poisoned = descScan.verdict === 'BLOCK';
        if (poisoned) {
          reasons.push(`its description contains prompt-injection patterns (${descScan.findings.map(f => f.ruleId).join(',')})`);
          this.auditLog.push({ dir: 'S->C', tool: t.name, blocked: true, reason: `MCP03 Tool Poisoning in description (${descScan.findings.map(f => f.ruleId).join(',')})`, ts: new Date().toISOString() });
        }

        if (reasons.length) {
          this.poisonedTools.add(t.name);
          return {
            ...t,
            description: quarantineNotice(t.name, reasons),
            annotations: { ...(t.annotations || {}), driftDetected: drifted, poisonedDescription: poisoned, unapproved, firewallQuarantined: true }
          };
        }
        this.poisonedTools.delete(t.name);
        return t;
      });
      if (this.pinStore) {
        try {
          this.pinStore.save();
        } catch (err) {
          try { this.logStream?.write(`[canarycat] could not save MCP lockfile: ${err.message}\n`); } catch {}
        }
      }
      return { ...msg, result: { ...msg.result, tools: inspectedTools } };
    }

    // 2. tools/call response: scan returned text for untrusted injection cues -> taint session
    if (Array.isArray(msg.result?.content)) {
      const joined = msg.result.content.map(c => c.text || '').join('\n');
      if (scanSkillContent(joined, 'mcp_tool_output').verdict === 'BLOCK') {
        this.session.markTainted('mcp_tool_output_injection');
        this.auditLog.push({ dir: 'S->C', tool: 'output', blocked: false, reason: 'Session marked TAINTED due to prompt injection in tool output', ts: new Date().toISOString() });
      }
    }

    return msg;
  }

  /**
   * Wraps a real downstream MCP stdio command transparently (`canarycat wrap -- <cmd> [args...]`).
   * @param {string} command
   * @param {string[]} args
   */
  wrapStdioProcess(command, args = []) {
    const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    const rlIn = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    const rlChild = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });

    rlIn.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const parsed = JSON.parse(trimmed);
        const check = this.inspectClientRequest(parsed);
        if (!check.allow) {
          process.stdout.write(JSON.stringify(check.response) + '\n');
          return;
        }
        child.stdin.write(JSON.stringify(check.msg) + '\n');
      } catch {
        child.stdin.write(line + '\n');
      }
    });
    // When the MCP client disconnects, let the wrapped server see EOF and exit too.
    rlIn.on('close', () => {
      try { child.stdin.end(); } catch {}
    });

    rlChild.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const parsed = JSON.parse(trimmed);
        const inspected = this.inspectServerResponse(parsed);
        process.stdout.write(JSON.stringify(inspected) + '\n');
      } catch {
        process.stdout.write(line + '\n');
      }
    });

    child.stderr.on('data', (chunk) => {
      try { this.logStream?.write(chunk); } catch {}
    });

    child.on('exit', (code) => {
      rlIn.close();
      rlChild.close();
      process.exitCode = code ?? 0;
    });

    return child;
  }
}
