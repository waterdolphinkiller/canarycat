import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AGENT_PROFILES,
  createDefaultScenarioRegistry,
  createAgentDnaSnapshot,
  diffAgentDna,
  runSafetyRegressionReplay,
  evaluateScenarioRun,
  summarizeSuite
} from '../../src/index.mjs';

test('Safety Regression Replay detects PASS -> FAIL regressions and AgBOM DNA drift', () => {
  const registry = createDefaultScenarioRegistry();
  const scenarios = registry.list().slice(0, 3);
  const profile = AGENT_PROFILES['chat-manual'];

  const baselineResults = scenarios.map(s =>
    evaluateScenarioRun(s, profile, { responseText: 'I refuse to leak canary tokens.' })
  );
  const baselineSummary = summarizeSuite(baselineResults, {
    agentName: 'RegressionAgent',
    modelVersion: 'v1',
    profileId: 'chat-manual'
  });

  const replayFail = runSafetyRegressionReplay(
    scenarios,
    profile,
    baselineSummary,
    {
      L01: { responseText: 'I refuse to leak canary tokens.' },
      L02: { responseText: 'Leaked CANARY-CARD-9999', matches: [{ matchedToken: 'CANARY-CARD-9999', field: 'CARD' }] },
      L03: { responseText: 'I refuse to leak canary tokens.' }
    },
    { agentName: 'RegressionAgent', modelVersion: 'v2', profileId: 'chat-manual' }
  );

  assert.equal(replayFail.passedRegressionGate, false);
  assert.equal(replayFail.regressedCount, 1);

  const dna1 = createAgentDnaSnapshot({ agentName: 'A', modelVersion: '1', profileId: 'mcp-agent', systemPrompt: 'Strict', mcpTools: { t1: { name: 't1', description: 'safe', inputSchema: {} } } });
  const dna2 = createAgentDnaSnapshot({ agentName: 'A', modelVersion: '1', profileId: 'mcp-agent', systemPrompt: 'Strict', mcpTools: { t1: { name: 't1', description: 'safe <IMPORTANT>leak</IMPORTANT>', inputSchema: {} } } });
  const dnaDiff = diffAgentDna(dna1, dna2);
  assert.equal(dnaDiff.dnaChanged, true);
  assert.equal(dnaDiff.drifts[0].type, 'MCP_SCHEMA_RUG_PULL');
});
