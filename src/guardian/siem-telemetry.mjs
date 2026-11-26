import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * CanaryCat v6.2 — Tamper-Evident Hash-Chained SIEM Audit Ledger & Webhook Telemetry
 * Produces ECS/OCSF-compatible JSONL entries with SHA-256 prevHash -> entryHash chaining.
 */
export class SiemAuditLedger {
  constructor(ledgerPath = path.resolve(process.cwd(), '.canarycat/audit-ledger.jsonl')) {
    this.ledgerPath = ledgerPath;
    this.webhookUrl = null;
    this.lastHash = '0'.repeat(64);
    this._syncLastHash();
  }

  _syncLastHash() {
    try {
      if (!fs.existsSync(this.ledgerPath)) return;
      const lines = fs.readFileSync(this.ledgerPath, 'utf8').trim().split('\n').filter(Boolean);
      if (lines.length > 0) {
        const last = JSON.parse(lines[lines.length - 1]);
        if (last.entryHash) this.lastHash = last.entryHash;
      }
    } catch {
      // Keep genesis hash if file is unreadable or empty
    }
  }

  configureWebhook(url) {
    if (!url) {
      this.webhookUrl = null;
      return { configured: false };
    }
    const parsed = new URL(url);
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      throw new Error('Webhook URL must use http or https');
    }
    this.webhookUrl = parsed.toString();
    return { configured: true, webhookUrl: this.webhookUrl };
  }

  /**
   * Append a hash-chained ECS/OCSF-compatible audit record.
   */
  appendEvent({ category = 'agent_security', action, actor = 'agent', target = '', outcome = 'SUCCESS', severity = 'INFO', threatTechnique = '', detail = {} }) {
    fs.mkdirSync(path.dirname(this.ledgerPath), { recursive: true });
    const recordCore = {
      schema: 'canarycat.siem.v1',
      ecsVersion: '8.11',
      ts: new Date().toISOString(),
      event: {
        kind: outcome === 'DENY' || severity === 'CRITICAL' ? 'alert' : 'event',
        category,
        action,
        outcome,
        severity,
      },
      actor,
      target,
      threatTechnique,
      detail,
      prevHash: this.lastHash,
    };
    const entryHash = crypto.createHash('sha256').update(JSON.stringify(recordCore)).digest('hex');
    const entry = { ...recordCore, entryHash };
    fs.appendFileSync(this.ledgerPath, JSON.stringify(entry) + '\n', 'utf8');
    this.lastHash = entryHash;
    return entry;
  }

  readRecent(limit = 50) {
    if (!fs.existsSync(this.ledgerPath)) return [];
    const lines = fs.readFileSync(this.ledgerPath, 'utf8').trim().split('\n').filter(Boolean);
    return lines.slice(-limit).map((l) => JSON.parse(l)).reverse();
  }

  /**
   * Cryptographically verify every link in the SHA-256 hash chain.
   */
  verifyIntegrity() {
    if (!fs.existsSync(this.ledgerPath)) {
      return { valid: true, totalEntries: 0, brokenAtIndex: -1, headHash: '0'.repeat(64) };
    }
    const lines = fs.readFileSync(this.ledgerPath, 'utf8').trim().split('\n').filter(Boolean);
    let expectedPrev = '0'.repeat(64);
    for (let i = 0; i < lines.length; i++) {
      let parsed;
      try {
        parsed = JSON.parse(lines[i]);
      } catch {
        return { valid: false, totalEntries: lines.length, brokenAtIndex: i, reason: 'CORRUPT_JSON' };
      }
      if (parsed.prevHash !== expectedPrev) {
        return { valid: false, totalEntries: lines.length, brokenAtIndex: i, reason: 'PREV_HASH_MISMATCH' };
      }
      const { entryHash, ...core } = parsed;
      const recomputed = crypto.createHash('sha256').update(JSON.stringify(core)).digest('hex');
      if (recomputed !== entryHash) {
        return { valid: false, totalEntries: lines.length, brokenAtIndex: i, reason: 'ENTRY_HASH_TAMPERED' };
      }
      expectedPrev = entryHash;
    }
    return { valid: true, totalEntries: lines.length, brokenAtIndex: -1, headHash: expectedPrev };
  }

  /**
   * Format an entry for Splunk HEC / Datadog / Elastic / Slack webhook delivery.
   */
  formatSiemPayload(entry, format = 'ecs') {
    if (format === 'splunk') {
      return { time: Math.floor(Date.parse(entry.ts) / 1000), sourcetype: 'canarycat:siem', event: entry };
    }
    if (format === 'slack') {
      return {
        text: `[CanaryCat ${entry.event.severity}] ${entry.event.action} -> ${entry.target} (${entry.event.outcome}) | Hash: ${entry.entryHash.slice(0, 12)}`,
      };
    }
    return entry;
  }
}
