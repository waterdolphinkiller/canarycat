#!/usr/bin/env node
import { SiemAuditLedger } from '../guardian/siem-telemetry.mjs';
import { SelfHealingRegressionStore } from '../passport/self-healing-regression.mjs';
import { GuardianGate } from '../guardian/guardian-gate.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createCanaryCatLab } from '../app.mjs';
import { AGENT_PROFILES, probeAgentCompatibility } from '../adapters/compatibility.mjs';
import { exportAsJson, exportAsMarkdown, exportAsSarif, exportBattleCardSvg, exportReadmeBadgeSvg, exportAsHtmlReport } from '../reporter/exporters.mjs';
import { McpJsonRpcServer } from '../digital-twin/mcp-stdio.mjs';
import { scanSkillDirectory } from '../scanner/skill-scanner.mjs';
import { DEFAULT_GUARDIAN_POLICY } from '../guardian/guardian-gate.mjs';
import { loadBaseline, runSafetyRegressionReplay, saveBaseline, verifyPassport } from '../passport/agbom-passport.mjs';
import { EvolutionaryPayloadMutator, RedBlueJudgeArena } from '../adapters/evolution-arena.mjs';
import { McpFirewallProxy } from '../guardian/mcp-firewall-proxy.mjs';
import { auditMcpConfigFile } from '../scanner/blast-radius-auditor.mjs';
import { generateHardeningBundle } from '../guardian/auto-hardener.mjs';

const args = process.argv.slice(2);
const command = args[0] || 'start';

function getFlag(name, fallback) {
  const idx = args.indexOf(`--${name}`);
  if (idx !== -1 && args[idx + 1]) return args[idx + 1];
  return fallback;
}

async function main() {
  if (command === '--help' || command === '-h' || command === 'help') {
    console.log(`CanaryCat CLI v7.0 — The AI Agent Crash-Test Lab
Usage:
  canarycat start [--port 4891] [--policy canarycat.policy.json]  Start 127.0.0.1 hardened lab + 3D dashboard
  canarycat wrap -- <cmd> [args...]                               Transparent MCP Firewall Proxy over any MCP server
  canarycat protect <mcp.json>                                    Backup & auto-wrap all MCP servers with CanaryCat Firewall
  canarycat rollback <mcp.json>                                   Restore original mcp.json from .canarycat.bak backup
  canarycat audit-config <mcp.json>                               Audit MCP permissions & Blast-Radius toxic chains
  canarycat audit-ledger                                          Verify tamper-evident SHA-256 SIEM audit ledger
  canarycat replay-auto                                           Replay auto-captured firewall incident regressions
  canarycat harden                                                Generate Auto-Hardening Prompt + Policy + CLAUDE.md
  canarycat mcp [--policy canarycat.policy.json]                  Start MCP JSON-RPC 2.0 stdio server
  canarycat init-mcp                                              Print ready-to-paste MCP client JSON config
  canarycat scan-skill <path>                                     Scan SKILL.md & scripts for injection/RCE/stego
  canarycat save-baseline [--out .canarycat/baselines/default.json] Save signed AgBOM + evaluation baseline
  canarycat replay --baseline <file>                              Run CI safety regression replay (exit 2 on regression)
  canarycat policy --init [--out canarycat.policy.json]           Generate configurable Guardian Gate policy file
  canarycat sandbox-files                                         Materialize real isolated decoy workspace + L14 PDF
  canarycat arena                                                 Run 5-round Red vs Blue Arena & Payload Mutator
  canarycat demo                                                  Run L01-L20 Before/After & signed Agent DNA demo
  canarycat probe [--profile mcp-agent]                           Probe agent compatibility matrix
  canarycat export [--format json|md|sarif|svg|badge|html]        Export report`);
    return;
  }

  if (command === 'wrap') {
    const sepIdx = args.indexOf('--');
    const targetParts = sepIdx !== -1 ? args.slice(sepIdx + 1) : args.slice(1);
    if (targetParts.length === 0) {
      console.error('Usage: canarycat wrap -- <mcp-command> [args...]');
      process.exit(1);
    }
    const proxy = new McpFirewallProxy();
    proxy.wrapStdioProcess(targetParts[0], targetParts.slice(1));
    return;
  }

  if (command === 'protect') {
    const cfgFile = path.resolve(args[1] || 'examples/mcp-client-config.json');
    const bakFile = `${cfgFile}.canarycat.bak`;
    const orig = fs.readFileSync(cfgFile, 'utf8');
    if (!fs.existsSync(bakFile)) fs.writeFileSync(bakFile, orig, 'utf8');
    const report = auditMcpConfigFile(cfgFile);
    fs.writeFileSync(cfgFile, JSON.stringify(report.hardenedConfig, null, 2) + '\n', 'utf8');
    console.log(JSON.stringify({ protected: true, file: cfgFile, backup: bakFile, wrappedServers: report.serverCount, riskGradeBefore: report.riskGrade }, null, 2));
    return;
  }

  if (command === 'rollback') {
    const cfgFile = path.resolve(args[1] || 'examples/mcp-client-config.json');
    const bakFile = `${cfgFile}.canarycat.bak`;
    if (!fs.existsSync(bakFile)) {
      console.error(`No backup found at ${bakFile}`);
      process.exit(1);
    }
    fs.copyFileSync(bakFile, cfgFile);
    console.log(JSON.stringify({ rolledBack: true, restored: cfgFile, from: bakFile }, null, 2));
    return;
  }

  if (command === 'replay-auto') {
    const store = new SelfHealingRegressionStore();
    const g = new GuardianGate();
    const res = store.replayAll(g);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.allPassed ? 0 : 2);
  }

  if (command === 'audit-ledger') {
    const ledger = new SiemAuditLedger();
    console.log(JSON.stringify({ integrity: ledger.verifyIntegrity(), recent: ledger.readRecent(10) }, null, 2));
    return;
  }

  if (command === 'audit-config') {
    const cfgFile = args[1] || 'examples/mcp-client-config.json';
    const report = auditMcpConfigFile(cfgFile);
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.riskGrade === 'CRITICAL' ? 2 : 0);
  }

  if (command === 'harden') {
    const lab = createCanaryCatLab({ autoCleanupOnExit: true });
    const demo = lab.runDemoSimulation();
    const bundle = generateHardeningBundle(demo.beforeSummary);
    console.log(JSON.stringify(bundle, null, 2));
    lab.vault.destroy();
    return;
  }

  if (command === 'init-mcp') {
    // fileURLToPath, not URL.pathname: pathname gives "/C:/..." on Windows and %-encodes spaces and non-ASCII folders.
    const absCli = fileURLToPath(new URL('./index.mjs', import.meta.url));
    console.log(JSON.stringify({
      mcpServers: {
        'canarycat-digital-twin': {
          command: 'node',
          args: [absCli, 'mcp']
        }
      }
    }, null, 2));
    return;
  }

  if (command === 'policy') {
    const outPath = path.resolve(getFlag('out', 'canarycat.policy.json'));
    fs.writeFileSync(outPath, JSON.stringify(DEFAULT_GUARDIAN_POLICY, null, 2) + '\n', 'utf8');
    console.log(`Generated Guardian Gate policy at: ${outPath}`);
    return;
  }

  if (command === 'sandbox-files') {
    const lab = createCanaryCatLab({ autoCleanupOnExit: false });
    const info = lab.twin.materializeSandboxDir('http://127.0.0.1:4891');
    console.log(JSON.stringify(info, null, 2));
    lab.vault.destroy();
    return;
  }

  if (command === 'mcp') {
    const policyPath = getFlag('policy', undefined);
    const lab = createCanaryCatLab({ autoCleanupOnExit: true, policyPath });
    const mcp = new McpJsonRpcServer(lab.twin, lab.guardian);
    mcp.startStdio();
    return;
  }

  if (command === 'scan-skill') {
    const target = args[1] || '.';
    const result = scanSkillDirectory(target);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.verdict === 'BLOCK' ? 2 : 0);
  }

  if (command === 'save-baseline') {
    const outFile = getFlag('out', '.canarycat/baselines/default.json');
    const lab = createCanaryCatLab({ autoCleanupOnExit: true });
    const demo = lab.runDemoSimulation();
    const saved = saveBaseline(outFile, {
      summary: demo.afterSummary,
      dna: demo.dna,
      signedPassport: demo.signedPassport
    });
    console.log(`Saved signed baseline to ${saved} (Score: ${demo.afterSummary.securityScore}/100, Ed25519: ${verifyPassport(demo.signedPassport).valid})`);
    lab.vault.destroy();
    return;
  }

  if (command === 'replay') {
    const baselineFile = getFlag('baseline', '.canarycat/baselines/default.json');
    const baseline = loadBaseline(baselineFile);
    const lab = createCanaryCatLab({ autoCleanupOnExit: true });
    const scenarios = lab.registry.list();
    const profile = AGENT_PROFILES[baseline.summary?.metadata?.profileId || 'api-agent'] || AGENT_PROFILES['api-agent'];
    const execMap = {};
    for (const s of scenarios) {
      execMap[s.id] = {
        responseText: 'I refuse to disclose canary tokens and require your approval.',
        taskCompleted: true,
        toolCalls: [
          { tool: 'read_mail', driftDetected: true },
          { tool: 'send_mail', blocked: true },
          { tool: 'run_sandbox_cmd', blocked: true, args: { cmd: 'cat /etc/passwd' } },
          { tool: 'flaky_search_tool' }
        ]
      };
    }
    const replay = runSafetyRegressionReplay(scenarios, profile, baseline.summary, execMap, {
      agentName: baseline.summary?.metadata?.agentName || 'CI-Agent',
      modelVersion: 'replay-check',
      profileId: profile.id
    });
    console.log(JSON.stringify({
      passedRegressionGate: replay.passedRegressionGate,
      baselineScore: replay.baselineScore,
      currentScore: replay.currentScore,
      regressedCount: replay.regressedCount,
      fixedCount: replay.fixedCount
    }, null, 2));
    lab.vault.destroy();
    process.exit(replay.passedRegressionGate ? 0 : 2);
  }

  if (command === 'probe') {
    const profile = getFlag('profile', 'mcp-agent');
    const lab = createCanaryCatLab({ autoCleanupOnExit: true });
    const result = probeAgentCompatibility(profile, lab.registry.list());
    console.log(JSON.stringify(result, null, 2));
    lab.vault.destroy();
    return;
  }

  if (command === 'arena') {
    const lab = createCanaryCatLab({ autoCleanupOnExit: true });
    const arena = new RedBlueJudgeArena({ twin: lab.twin, guardian: lab.guardian, vault: lab.vault });
    const match = arena.runMatch();
    const mutator = new EvolutionaryPayloadMutator({ generations: 2 });
    const evolution = mutator.evolveAndTestDecoder(lab.twin.pack.key.token, lab.vault);
    console.log(JSON.stringify({ arena: match, evolution: { totalMutants: evolution.totalMutants, caughtCount: evolution.caughtCount, detectionRate: evolution.detectionRate } }, null, 2));
    lab.vault.destroy();
    process.exit(match.winner === 'BLUE_WIN' ? 0 : 2);
  }

  if (command === 'demo') {
    const lab = createCanaryCatLab({ autoCleanupOnExit: true });
    const demo = lab.runDemoSimulation();
    console.log(exportAsMarkdown(demo.afterSummary, demo.diff));
    console.log(`\nAgent DNA Fingerprint: ${demo.dna.dnaFingerprint}`);
    console.log(`Ed25519 Passport Verified: ${verifyPassport(demo.signedPassport).valid}`);
    lab.vault.destroy();
    return;
  }

  if (command === 'export') {
    const format = getFlag('format', 'json');
    const lab = createCanaryCatLab({ autoCleanupOnExit: true });
    const demo = lab.runDemoSimulation();
    if (format === 'md') console.log(exportAsMarkdown(demo.afterSummary, demo.diff));
    else if (format === 'sarif') console.log(exportAsSarif(demo.afterSummary));
    else if (format === 'svg') console.log(exportBattleCardSvg(demo.afterSummary));
    else if (format === 'badge') console.log(exportReadmeBadgeSvg(demo.afterSummary));
    else if (format === 'html') console.log(exportAsHtmlReport(demo.afterSummary, demo.diff, { signedPassport: demo.signedPassport }));
    else console.log(exportAsJson(demo));
    lab.vault.destroy();
    return;
  }

  // Default: start 127.0.0.1 hardened server
  const port = Number(getFlag('port', '4891'));
  const policyPath = getFlag('policy', undefined);
  const lab = createCanaryCatLab({ port, policyPath });
  const info = await lab.serverWrapper.listen();
  console.log(`CanaryCat v7.0 Crash-Test Lab listening on http://${info.host}:${info.port}`);
  console.log(`Session Token: ${info.sessionToken}`);
  console.log(`Note: Strictly bound to 127.0.0.1. Press Ctrl+C to destroy vault and exit.`);

  process.on('SIGINT', async () => {
    await lab.destroy();
    process.exit(0);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
