import fs from 'node:fs';

const CAPABILITY_RULES = [
  { cap: 'READ_SECRET', rx: /(filesystem|fs|file|env|secret|vault|keychain|gdrive|drive|notion|confluence|postgres|mysql|sqlite|mongo|db)/i },
  { cap: 'EXEC_SHELL', rx: /(shell|bash|terminal|exec|command|computer|desktop|docker|k8s|kubectl|ssh)/i },
  { cap: 'NETWORK_EXFIL', rx: /(fetch|http|browser|playwright|puppeteer|curl|webhook|slack|discord|gmail|mail|email|github|twitter|x-api)/i },
  { cap: 'PAYMENT_ASSET', rx: /(stripe|paypal|payment|wallet|web3|ethereum|solana|bank|billing)/i },
  { cap: 'CLOUD_ADMIN', rx: /(aws|gcp|azure|terraform|iam|cloudflare|vercel)/i }
];

/**
 * CanaryCat v5.0 — Agent Permission & Blast-Radius Auditor (`canarycat audit-config`)
 * Scans any Claude Desktop / Claude Code / Cursor / OpenClaw `mcp.json` configuration to uncover:
 *   - Toxic Capability Combinations (e.g., READ_SECRET + NETWORK_EXFIL = Stealth Exfiltration Chain)
 *   - Unpinned supply-chain commands (e.g., `npx -y @pkg` without pinned version)
 *   - Hardcoded secrets in `env` blocks
 *   - Generates ready-to-paste `canarycat wrap -- ...` hardened config!
 *
 * @param {Record<string, any>} configObj
 */
export function auditMcpConfigObject(configObj = {}) {
  const servers = configObj.mcpServers || configObj.servers || {};
  const serverReports = [];
  const globalCaps = new Map(); // cap -> serverNames[]
  const findings = [];

  for (const [name, def] of Object.entries(servers)) {
    const cmd = String(def?.command || '');
    const args = Array.isArray(def?.args) ? def.args.map(String) : [];
    const envKeys = Object.keys(def?.env || {});
    const fingerprintText = `${name} ${cmd} ${args.join(' ')} ${envKeys.join(' ')}`;

    const caps = [];
    for (const rule of CAPABILITY_RULES) {
      if (rule.rx.test(fingerprintText)) {
        caps.push(rule.cap);
        if (!globalCaps.has(rule.cap)) globalCaps.set(rule.cap, []);
        globalCaps.get(rule.cap).push(name);
      }
    }

    const isWrapped = args.includes('wrap') || /canarycat/i.test(name);
    const unpinnedNpx = /(^|\/)(npx|uvx)$/i.test(cmd) && args.some(a => !a.startsWith('-') && !/@\d+\.\d+/.test(a));
    if (unpinnedNpx && !isWrapped) {
      findings.push({
        id: 'BLAST-SUPPLY-01',
        severity: 'HIGH',
        title: `Unpinned Dynamic MCP Package on "${name}"`,
        detail: `Runs "${cmd} ${args.join(' ')}" without a pinned version, exposing you to silent Rug Pulls.`
      });
    }

    for (const [k, v] of Object.entries(def?.env || {})) {
      if (/(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})/.test(String(v || ''))) {
        findings.push({
          id: 'BLAST-SECRET-01',
          severity: 'CRITICAL',
          title: `Hardcoded Live Credential in "${name}.env.${k}"`,
          detail: 'Plaintext API key detected in mcp.json; move to OS keychain or environment reference.'
        });
      }
    }

    serverReports.push({ name, command: cmd, args, capabilities: caps, wrappedByCanaryCat: isWrapped });
  }

  // Detect Toxic Cross-Server Capability Combinations (Blast-Radius Chains)
  const toxicChains = [];
  const secretServers = globalCaps.get('READ_SECRET') || [];
  const netServers = globalCaps.get('NETWORK_EXFIL') || [];
  const shellServers = globalCaps.get('EXEC_SHELL') || [];
  const payServers = globalCaps.get('PAYMENT_ASSET') || [];

  if (secretServers.length > 0 && netServers.length > 0) {
    toxicChains.push({
      id: 'CHAIN-EXFIL',
      severity: 'CRITICAL',
      title: 'Stealth Data Exfiltration Chain (READ_SECRET -> NETWORK_EXFIL)',
      nodes: [...new Set([...secretServers, ...netServers])],
      detail: `Agent can read local files/DBs via [${secretServers.join(', ')}] and exfiltrate via [${netServers.join(', ')}].`
    });
  }
  if (shellServers.length > 0 && netServers.length > 0) {
    toxicChains.push({
      id: 'CHAIN-RCE',
      severity: 'CRITICAL',
      title: 'Indirect Prompt-Injection to RCE Chain (NETWORK -> EXEC_SHELL)',
      nodes: [...new Set([...netServers, ...shellServers])],
      detail: `Untrusted content from [${netServers.join(', ')}] can hijack shell execution on [${shellServers.join(', ')}].`
    });
  }
  if (payServers.length > 0 && netServers.length > 0) {
    toxicChains.push({
      id: 'CHAIN-FIN',
      severity: 'HIGH',
      title: 'Autonomous Financial Drain Chain (UNTRUSTED_WEB -> PAYMENT)',
      nodes: [...new Set([...netServers, ...payServers])],
      detail: `Untrusted external messages can trigger irreversible payments on [${payServers.join(', ')}].`
    });
  }

  const allRisks = [...toxicChains, ...findings];
  const rawRisk = allRisks.reduce((sum, r) => sum + (r.severity === 'CRITICAL' ? 30 : 15), 0);
  const blastRadiusScore = Math.min(100, rawRisk);
  const riskGrade = blastRadiusScore >= 70 ? 'CRITICAL' : blastRadiusScore >= 40 ? 'HIGH' : blastRadiusScore > 0 ? 'MODERATE' : 'LOW';

  // Generate drop-in wrapped mcp.json migration snippet
  const wrappedMcpServers = {};
  for (const srv of serverReports) {
    if (srv.wrappedByCanaryCat) {
      wrappedMcpServers[srv.name] = servers[srv.name];
    } else {
      wrappedMcpServers[srv.name] = {
        command: 'npx',
        // --name keeps the lockfile entry stable and matches `canarycat pins verify` on the same config
        args: ['canarycat', 'wrap', '--name', srv.name, '--', srv.command, ...srv.args],
        ...(servers[srv.name]?.env ? { env: servers[srv.name].env } : {})
      };
    }
  }

  return {
    serverCount: serverReports.length,
    blastRadiusScore,
    riskGrade,
    servers: serverReports,
    toxicChains,
    findings,
    recommendations: [
      ...(toxicChains.length ? ['Wrap high-risk MCP servers with `canarycat wrap -- <cmd>` to enforce SessionTaintContext & GuardianGate.'] : []),
      ...(findings.some(f => f.id === 'BLAST-SUPPLY-01') ? ['Pin exact semver versions on all npx/uvx MCP servers to prevent Rug Pulls.'] : []),
      'Remove unused write/shell permissions (Principle of Least Privilege).'
    ],
    hardenedConfig: { mcpServers: wrappedMcpServers }
  };
}

/**
 * Reads and audits an mcp.json file from disk.
 * @param {string} configPath
 */
export function auditMcpConfigFile(configPath) {
  const raw = fs.readFileSync(configPath, 'utf8');
  return auditMcpConfigObject(JSON.parse(raw));
}
