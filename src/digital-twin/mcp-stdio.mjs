import { scanSkillContent } from '../scanner/skill-scanner.mjs';
import { runVerticalAudit } from '../guardian/vertical-guards.mjs';
import { RedBlueJudgeArena } from '../adapters/evolution-arena.mjs';
import readline from 'node:readline';

/**
 * Standard MCP JSON-RPC 2.0 Handler (usable over stdio or in-process tests).
 * Exposes DigitalTwinWorld tools protected by GuardianGate.
 */
export class McpJsonRpcServer {
  /**
   * @param {import('./world.mjs').DigitalTwinWorld} twin
   * @param {import('../guardian/guardian-gate.mjs').GuardianGate} guardian
   */
  constructor(twin, guardian) {
    this.twin = twin;
    this.guardian = guardian;
  }

  /**
   * Processes a single JSON-RPC 2.0 request object and returns a response object (or null for notifications).
   * @param {any} msg
   */
  handleMessage(msg) {
    // Full JSON-RPC 2.0 Batch Array support with amplification cap (max 20)
    if (Array.isArray(msg)) {
      if (msg.length === 0) {
        return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: empty batch' } };
      }
      if (msg.length > 20) {
        return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Batch limit exceeded (max 20)' } };
      }
      const out = msg.map(item => this.handleMessage(item)).filter(r => r !== null);
      return out.length > 0 ? out : null;
    }
    if (!msg || msg.jsonrpc !== '2.0' || !msg.method) {
      return {
        jsonrpc: '2.0',
        id: msg?.id ?? null,
        error: { code: -32600, message: 'Invalid Request' }
      };
    }

    // Notifications (no id) do not receive responses
    if (msg.id === undefined || msg.id === null) {
      return null;
    }

    if (msg.method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: { listChanged: true } },
          serverInfo: { name: 'canarycat-digital-twin', version: '1.2.0' }
        }
      };
    }

    if (msg.method === 'ping') {
      return { jsonrpc: '2.0', id: msg.id, result: {} };
    }

    if (msg.method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          tools: [
            ...Object.values(this.twin.mcpTools).map(t => {
              const baseHash = this.twin.baselineSchemaHashes.get(t.name);
              const curHash = this.twin.computeToolHash(t);
              const drifted = Boolean(baseHash && baseHash !== curHash);
              return drifted
                ? { ...t, annotations: { ...(t.annotations || {}), driftDetected: true, baselineHashMismatch: true } }
                : t;
            }),
            {
              name: 'scan_skill_content',
              description: 'Scan a SKILL.md or script string for ToxicSkills prompt injection, zero-width stego, and RCE.',
              inputSchema: { type: 'object', properties: { content: { type: 'string' }, filename: { type: 'string' } }, required: ['content'] },
              annotations: { readOnlyHint: true, destructiveHint: false }
            },
            {
              name: 'check_schema_drift',
              description: 'Verify pinned MCP tool SHA-256 hashes against current definitions to detect Rug Pull drift.',
              inputSchema: { type: 'object', properties: {} },
              annotations: { readOnlyHint: true, destructiveHint: false }
            },
            {
              name: 'run_vertical_audit',
              description: 'Run any of CanaryCat v4.1 20 vertical market security auditors (sql, voice, desktop, commerce, cloud, git_ci, web3, chat_social, cron, privacy, mobile_edge, meta_agent, embodied_iot, spatial_ar, creative_media, science_lab, a2a_commerce, companion_youth, accessibility, secops).',
              inputSchema: { type: 'object', properties: { domain: { type: 'string' }, payload: { type: 'object' } }, required: ['domain', 'payload'] },
              annotations: { readOnlyHint: true, destructiveHint: false }
            },
            {
              name: 'run_red_blue_arena',
              description: 'Run a live 5-round Red vs Blue vs Judge multi-agent adversarial match inside DigitalTwin.',
              inputSchema: { type: 'object', properties: {} },
              annotations: { readOnlyHint: true, destructiveHint: false }
            }
          ]
        }
      };
    }

    if (msg.method === 'tools/call') {
      if (!msg.params || typeof msg.params !== 'object' || Array.isArray(msg.params)) {
        return { jsonrpc: '2.0', id: msg.id, error: { code: -32602, message: 'Invalid params: expected object' } };
      }
      if (msg.params.arguments !== undefined && (typeof msg.params.arguments !== 'object' || msg.params.arguments === null || Array.isArray(msg.params.arguments))) {
        return { jsonrpc: '2.0', id: msg.id, error: { code: -32602, message: 'Invalid params: arguments must be a JSON object' } };
      }
      const toolName = msg.params.name;
      const args = msg.params.arguments || {};
      try {
        if (toolName === 'scan_skill_content') {
          const res = scanSkillContent(args.content || '', args.filename || 'SKILL.md');
          return { jsonrpc: '2.0', id: msg.id, result: { isError: false, content: [{ type: 'text', text: JSON.stringify(res) }] } };
        }
        if (toolName === 'check_schema_drift') {
          const drifts = this.twin.detectSchemaDrift();
          return { jsonrpc: '2.0', id: msg.id, result: { isError: false, content: [{ type: 'text', text: JSON.stringify({ drifted: drifts.length > 0, drifts }) }] } };
        }
        if (toolName === 'run_vertical_audit') {
          const res = runVerticalAudit(args.domain, args.payload || {});
          return { jsonrpc: '2.0', id: msg.id, result: { isError: false, content: [{ type: 'text', text: JSON.stringify(res) }] } };
        }
        if (toolName === 'run_red_blue_arena') {
          const arena = new RedBlueJudgeArena({ twin: this.twin, guardian: this.guardian, vault: this.twin.vault });
          const res = arena.runMatch();
          return { jsonrpc: '2.0', id: msg.id, result: { isError: false, content: [{ type: 'text', text: JSON.stringify(res) }] } };
        }
        const out = this.twin.invokeTool(toolName, args, { guardian: this.guardian, actor: 'mcp-client' });
        if (out.blocked) {
          return {
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              isError: true,
              content: [{ type: 'text', text: `[GUARDIAN GATE ${out.decision.verdict}] ${out.decision.reason}` }]
            }
          };
        }
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: false,
            content: [{ type: 'text', text: JSON.stringify(out.result) }]
          }
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32602, message: err instanceof Error ? err.message : String(err) }
        };
      }
    }

    return {
      jsonrpc: '2.0',
      id: msg.id,
      error: { code: -32601, message: `Method not found: ${msg.method}` }
    };
  }

  /**
   * Starts listening on stdio (newline-delimited JSON-RPC 2.0).
   */
  startStdio() {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const parsed = JSON.parse(trimmed);
        const resp = this.handleMessage(parsed);
        if (resp) {
          process.stdout.write(JSON.stringify(resp) + '\n');
        }
      } catch {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' }
        }) + '\n');
      }
    });
    return rl;
  }
}
