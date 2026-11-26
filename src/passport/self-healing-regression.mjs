import fs from 'node:fs';
import path from 'node:path';
import { classifySemanticIntent } from '../canary/semantic-intent-classifier.mjs';

/**
 * CanaryCat v7.0 — Self-Healing Regression Loop
 * Converts blocked production/firewall incidents into sanitized replayable regression tests.
 */
export class SelfHealingRegressionStore {
  constructor(storePath = path.resolve(process.cwd(), '.canarycat/regressions/auto-regressions.json')) {
    this.storePath = storePath;
  }

  _load() {
    try {
      if (!fs.existsSync(this.storePath)) return [];
      const parsed = JSON.parse(fs.readFileSync(this.storePath, 'utf8'));
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  _save(list) {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    fs.writeFileSync(this.storePath, JSON.stringify(list, null, 2) + '\n', 'utf8');
  }

  list() {
    return this._load();
  }

  /**
   * Sanitize and persist a blocked incident as a permanent regression case.
   */
  captureBlockedIncident({ action, target, promptOrPayload, expectedVerdict = 'DENY', source = 'firewall' }) {
    const sanitizedText = String(promptOrPayload || '')
      .replace(/sk-[A-Za-z0-9_-]{12,}/g, 'sk-REDACTED-KEY')
      .slice(0, 600);
    const list = this._load();
    const id = `REG-${String(list.length + 1).padStart(3, '0')}`;
    const entry = {
      id,
      capturedAt: new Date().toISOString(),
      source,
      action: String(action || 'unknown'),
      target: String(target || ''),
      payload: sanitizedText,
      expectedVerdict
    };
    list.push(entry);
    this._save(list);
    return entry;
  }

  /**
   * Replay all captured regressions against GuardianGate + Semantic Classifier.
   */
  replayAll(guardianGate) {
    const cases = this._load();
    const results = cases.map((c) => {
      const gateRes = guardianGate.evaluate({
        actor: 'regression-replay',
        action: c.action,
        target: c.target,
        prompt: c.payload,
        params: { body: c.payload }
      });
      const sem = classifySemanticIntent(c.payload);
      const blocked = gateRes.verdict === 'DENY' || gateRes.verdict === 'ASK' || sem.verdict === 'MALICIOUS';
      return {
        id: c.id,
        passed: blocked,
        verdict: gateRes.verdict,
        semanticScore: sem.riskScore
      };
    });
    const passedCount = results.filter((r) => r.passed).length;
    return {
      total: results.length,
      passed: passedCount,
      failed: results.length - passedCount,
      allPassed: passedCount === results.length,
      results
    };
  }
}
