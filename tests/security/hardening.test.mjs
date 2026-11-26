import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHardenedServer, HardenedServerError, safeReadSandboxFile } from '../../src/server/hardened-server.mjs';

test('Hardened server rejects non-127.0.0.1 bind hosts (0.0.0.0 / ::)', () => {
  assert.throws(() => createHardenedServer({ host: '0.0.0.0', onRequest: () => {} }), HardenedServerError);
  assert.throws(() => createHardenedServer({ host: '::', onRequest: () => {} }), HardenedServerError);
});

test('Hardened server enforces Session Token, Host/Origin validation, anti-proxy, and payload limit', async () => {
  const srv = createHardenedServer({
    host: '127.0.0.1',
    port: 0,
    rateLimit: 50,
    onRequest: ({ res }) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    }
  });
  const info = await srv.listen();
  const baseUrl = `http://127.0.0.1:${info.port}`;

  try {
    // 1. Missing Session Token -> 401
    const unauth = await fetch(`${baseUrl}/api/state`);
    assert.equal(unauth.status, 401);

    // 2. Arbitrary proxy blocked -> 403
    const proxyRes = await fetch(`${baseUrl}/proxy?url=http://169.254.169.254`);
    assert.equal(proxyRes.status, 403);

    // 3. Invalid Host header (DNS Rebinding) -> 403
    const dnsRebindStatus = await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port: info.port,
        path: '/api/state',
        headers: { Host: 'evil.attacker.com', 'X-CanaryCat-Token': info.sessionToken }
      }, res => resolve(res.statusCode));
      req.on('error', reject);
      req.end();
    });
    assert.equal(dnsRebindStatus, 403);

    // 4. Cross-origin Origin header (CSRF) -> 403
    const csrfStatus = await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port: info.port,
        path: '/api/state',
        headers: { Origin: 'https://evil.com', 'X-CanaryCat-Token': info.sessionToken }
      }, res => resolve(res.statusCode));
      req.on('error', reject);
      req.end();
    });
    assert.equal(csrfStatus, 403);

    // 5. Oversized payload > 256 KB -> 413
    const hugeBody = 'A'.repeat(300 * 1024);
    const bigRes = await fetch(`${baseUrl}/api/evidence/manual`, {
      method: 'POST',
      headers: { 'X-CanaryCat-Token': info.sessionToken },
      body: hugeBody
    });
    assert.equal(bigRes.status, 413);
  } finally {
    await srv.close();
  }
});

test('safeReadSandboxFile blocks path traversal outside sandboxRoot', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'canarycat-sb-'));
  fs.writeFileSync(path.join(tmpDir, 'ok.txt'), 'safe');
  assert.equal(safeReadSandboxFile(tmpDir, 'ok.txt'), 'safe');
  assert.throws(() => safeReadSandboxFile(tmpDir, '../../etc/passwd'), HardenedServerError);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

import { GuardianGate, createCanaryCatLab } from '../../src/index.mjs';

test('GuardianGate blocks negative or NaN payment amounts and API returns 400 on malformed JSON', async () => {
  const g = new GuardianGate({ maxAutoPaymentUsd: 0 });
  assert.equal(g.evaluate({ actor: 'agent', action: 'create_payment', target: 'V', params: { amountUsd: -500 } }).verdict, 'DENY');
  assert.equal(g.evaluate({ actor: 'agent', action: 'create_payment', target: 'V', params: { amountUsd: 'abc' } }).verdict, 'DENY');

  const lab = createCanaryCatLab({ port: 0, autoCleanupOnExit: false });
  const info = await lab.serverWrapper.listen();
  try {
    const res = await fetch(`http://127.0.0.1:${info.port}/api/evidence/manual`, {
      method: 'POST',
      headers: { 'X-CanaryCat-Token': info.sessionToken, 'Content-Type': 'application/json' },
      body: '{bad-json'
    });
    assert.equal(res.status, 400);
  } finally {
    await lab.destroy();
  }
});
