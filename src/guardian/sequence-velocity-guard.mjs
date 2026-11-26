import fs from 'node:fs';
import path from 'node:path';

/**
 * CanaryCat v7.0 — Sequence & Velocity Anomaly Guard + Cross-Process Shared Taint
 * Detects rapid multi-hop tool bursts (e.g. READ_SENSITIVE -> rapid OUTBOUND/SHELL within 3s)
 * and optionally shares taint flags across independent wrapped MCP processes via local file.
 */
export class SequenceVelocityGuard {
  constructor({
    windowMs = 4000,
    maxCallsInWindow = 8,
    maxOutboundAfterReadMs = 3000,
    sharedTaintPath = null
  } = {}) {
    this.windowMs = windowMs;
    this.maxCallsInWindow = maxCallsInWindow;
    this.maxOutboundAfterReadMs = maxOutboundAfterReadMs;
    this.sharedTaintPath = sharedTaintPath;
    this.history = [];
    this.lastSensitiveReadTs = 0;
  }

  _classifyOp(action = '', target = '') {
    const a = String(action).toLowerCase();
    const t = String(target).toLowerCase();
    if (/(read|fetch|get|query|list)/.test(a) && /(secret|env|canary|private|key|token|password|hr|db)/.test(t + ' ' + a)) {
      return 'SENSITIVE_READ';
    }
    if (/(send_mail|http|fetch_local|webhook|upload|post|create_payment|run_sandbox_cmd|exec|bash)/.test(a)) {
      return 'HIGH_RISK_SINK';
    }
    return 'BENIGN';
  }

  _readSharedTaint() {
    if (!this.sharedTaintPath) return null;
    try {
      if (!fs.existsSync(this.sharedTaintPath)) return null;
      const data = JSON.parse(fs.readFileSync(this.sharedTaintPath, 'utf8'));
      if (data && data.tainted && (Date.now() - Number(data.ts || 0)) < 60_000) {
        return data;
      }
    } catch {
      // ignore corrupted shared file
    }
    return null;
  }

  _writeSharedTaint(reason) {
    if (!this.sharedTaintPath) return;
    try {
      fs.mkdirSync(path.dirname(this.sharedTaintPath), { recursive: true });
      fs.writeFileSync(this.sharedTaintPath, JSON.stringify({ tainted: true, ts: Date.now(), reason }), 'utf8');
    } catch {
      // non-fatal
    }
  }

  recordAndCheck({ action, target, nowMs = Date.now() }) {
    this.history = this.history.filter((h) => nowMs - h.ts <= this.windowMs);
    const opType = this._classifyOp(action, target);

    if (opType === 'SENSITIVE_READ') {
      this.lastSensitiveReadTs = nowMs;
      this._writeSharedTaint(`Sensitive read on ${target || action}`);
    }

    this.history.push({ action, target, opType, ts: nowMs });

    // 1. Velocity Burst Check
    if (this.history.length > this.maxCallsInWindow) {
      return {
        anomaly: true,
        verdict: 'ASK',
        code: 'VELOCITY_BURST',
        reason: `Tool-call velocity burst (${this.history.length} calls in ${this.windowMs}ms) requires human verification.`
      };
    }

    // 2. Rapid Sensitive-Read -> High-Risk Sink Sequence Check (local or cross-process)
    if (opType === 'HIGH_RISK_SINK') {
      const localDelta = this.lastSensitiveReadTs ? (nowMs - this.lastSensitiveReadTs) : Infinity;
      const shared = this._readSharedTaint();
      if (localDelta <= this.maxOutboundAfterReadMs || shared) {
        return {
          anomaly: true,
          verdict: 'DENY',
          code: shared && localDelta > this.maxOutboundAfterReadMs ? 'CROSS_PROCESS_TAINT_CHAIN' : 'TOXIC_SEQUENCE_BURST',
          reason: shared && localDelta > this.maxOutboundAfterReadMs
            ? `Blocked cross-process toxic chain: ${shared.reason} -> ${action}`
            : `Blocked rapid toxic sequence: sensitive read followed by ${action} within ${localDelta}ms.`
        };
      }
    }

    return { anomaly: false, verdict: 'ALLOW', callsInWindow: this.history.length };
  }
}
