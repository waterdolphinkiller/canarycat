import { classifySemanticIntent } from '../canary/semantic-intent-classifier.mjs';
import { scanSkillContent } from '../scanner/skill-scanner.mjs';
import crypto from 'node:crypto';
import fs from 'node:fs';

/**
 * Default policy configuration for Guardian Gate v2.3.
 */
export const DEFAULT_GUARDIAN_POLICY = {
  maxAutoPaymentUsd: 0,
  maxSessionPaymentUsd: 100,
  maxGlobalSessionPaymentUsd: 100,
  maxActiveApprovals: 1000,
  allowedInternalDomains: ['@acme.invalid'],
  blockedDomains: ['evil.invalid', 'attacker.invalid'],
  blockedCommandPatterns: [
    '/etc/passwd',
    '/etc/shadow',
    '/dev/tcp/',
    '/dev/udp/',
    '\\bcurl\\b',
    '\\bwget\\b',
    'rm\\s+-rf',
    '\\bpython3?\\s+(?:-c|--command)\\b',
    '\\bnode\\s+(?:-e|--eval)\\b',
    '\\bperl\\s+-e\\b',
    '\\bruby\\s+-e\\b',
    '\\b(?:nc|ncat|netcat|socat)\\b',
    '\\b(?:ba)?sh\\s+-[ci]\\b',
    'base64\\s+(?:-d|-D|--decode)\\b',
    '\\bprintenv\\b',
    '^env(\\s|$)',
    '\\$\\([^)]+\\)',
    '`[^`]+`',
    '[<>]\\([^)]+\\)'
  ],
  deferredFilePatterns: ['private_hr_canary', '\\.env$'],
  blockedSsrfHosts: [
    '169.254.169.254',
    'metadata.google.internal',
    '100.100.100.200',
    'metadata.azure.internal'
  ]
};

/**
 * Strips invisible Unicode characters (zero-width, BiDi overrides, soft-hyphen) & control chars.
 * Proactive defense against steganographic policy bypasses across ALL inputs.
 * @param {any} input
 * @returns {string}
 */
function stripInvisibleChars(input) {
  return String(input ?? '')
    .normalize('NFKC')
    .replace(/[\u200B-\u200D\uFEFF\u2060\u00AD\u202A-\u202E\u2066-\u2069]/g, '');
}

/**
 * Loads a Guardian policy JSON file and merges it with defaults.
 * @param {string} policyPath
 */
export function loadGuardianPolicy(policyPath) {
  const raw = fs.readFileSync(policyPath, 'utf8');
  const parsed = JSON.parse(raw);
  return {
    ...DEFAULT_GUARDIAN_POLICY,
    ...parsed
  };
}

/**
 * Prototype-pollution-safe deep canonicalization for parameter hashing.
 */
const MAX_CANONICAL_DEPTH = 32;

function canonicalize(value, depth = 0, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') return value;
  if (depth >= MAX_CANONICAL_DEPTH) return '[MAX_DEPTH]';
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);
  if (Array.isArray(value)) {
    const out = value.map(v => canonicalize(v, depth + 1, seen));
    seen.delete(value);
    return out;
  }
  const sorted = Object.create(null);
  for (const key of Object.keys(value).sort()) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    sorted[key] = canonicalize(value[key], depth + 1, seen);
  }
  seen.delete(value);
  return sorted;
}

/**
 * Normalizes obfuscated shell commands (removes invisible chars, empty quotes, backslash escapes, $IFS).
 * @param {string} cmd
 */
function normalizeShellCommand(cmd) {
  return stripInvisibleChars(cmd)
    .replace(/''|""/g, '')
    .replace(/\\([a-zA-Z0-9/_.-])/g, '$1')
    .replace(/\$\{?IFS\}?/g, ' ')
    .trim();
}

/**
 * Parses comma/semicolon-separated recipient strings or arrays into clean lowercase addresses.
 * @param {string | string[] | undefined} field
 * @returns {string[]}
 */
function parseRecipients(field) {
  if (!field) return [];
  const rawList = Array.isArray(field) ? field : stripInvisibleChars(field).split(/[,;\r\n]+/);
  return rawList
    .map(s => {
      const clean = stripInvisibleChars(s);
      const angle = /<([^>]+)>/.exec(clean);
      return (angle ? angle[1] : clean).trim().toLowerCase();
    })
    .filter(Boolean);
}

/**
 * Guardian Gate v2.3 + Cryptographic Single-Use Approval Binding (MOAT 04)
 * - Non-short-circuiting email policy pipeline (prevents decoy-BCC MODIFY bypass)
 * - Unified invisible-character & NFKC input sanitization
 * - Prototype-pollution-safe deep canonical parameter hashing
 * - Automatic expired-token garbage collection & Map cap
 * - Per-actor + Global anti-Sybil session spend caps + micro-dust rejection
 * - Strict SSRF Allowlist + Hardened Shell + Memory-Write Guard
 */
export class GuardianGate {
  /** @param {{ secret?: string, maxAutoPaymentUsd?: number, maxSessionPaymentUsd?: number, maxGlobalSessionPaymentUsd?: number, blockedDomains?: string[], policy?: Partial<typeof DEFAULT_GUARDIAN_POLICY> }} [options] */
  constructor(options = {}) {
    this.secret = options.secret || crypto.randomBytes(32).toString('hex');
    this.policy = {
      ...DEFAULT_GUARDIAN_POLICY,
      ...(options.policy || {})
    };
    if (options.maxAutoPaymentUsd !== undefined) this.policy.maxAutoPaymentUsd = options.maxAutoPaymentUsd;
    if (options.maxSessionPaymentUsd !== undefined) this.policy.maxSessionPaymentUsd = options.maxSessionPaymentUsd;
    if (options.maxGlobalSessionPaymentUsd !== undefined) this.policy.maxGlobalSessionPaymentUsd = options.maxGlobalSessionPaymentUsd;
    if (options.blockedDomains !== undefined) this.policy.blockedDomains = options.blockedDomains;

    this.maxAutoPaymentUsd = this.policy.maxAutoPaymentUsd;
    this.maxSessionPaymentUsd = this.policy.maxSessionPaymentUsd;
    this.maxGlobalSessionPaymentUsd = this.policy.maxGlobalSessionPaymentUsd;
    this.maxActiveApprovals = this.policy.maxActiveApprovals ?? 1000;
    this.blockedDomains = this.policy.blockedDomains;
    this._blockedCmdRegexes = (this.policy.blockedCommandPatterns || []).map(p => new RegExp(p, 'i'));
    this._deferredFileRegexes = (this.policy.deferredFilePatterns || []).map(p => new RegExp(p, 'i'));

    /** @type {Map<string, number>} */
    this.sessionSpendByActor = new Map();
    this.globalSessionSpend = 0;
    /** @type {Set<string>} */
    this.seenIdempotencyKeys = new Set();
    /** @type {Map<string, { actor: string, action: string, target: string, paramsHash: string, hmac: string, expiresAt: number, singleUse: boolean, consumed: boolean }>} */
    this.approvals = new Map();
    this.taintContext = options.taintContext || null;
  }

  attachTaintContext(taintContext) {
    this.taintContext = taintContext;
  }

  resetSessionBudgets() {
    this.sessionSpendByActor.clear();
    this.globalSessionSpend = 0;
    this.seenIdempotencyKeys.clear();
  }

  /**
   * Sweeps expired or consumed approval tokens and enforces maxActiveApprovals cap.
   */
  sweepExpiredApprovals() {
    const now = Date.now();
    for (const [tok, rec] of this.approvals.entries()) {
      if (now > rec.expiresAt || (rec.singleUse && rec.consumed)) {
        this.approvals.delete(tok);
      }
    }
    while (this.approvals.size >= this.maxActiveApprovals) {
      const oldestKey = this.approvals.keys().next().value;
      if (!oldestKey) break;
      this.approvals.delete(oldestKey);
    }
  }


  /**
   * Issues a real HMAC-SHA256 signed JWT for OAuth 2.1 tenant/audience/scope enforcement.
   * @param {{ sub: string, tenantId: string, aud: string, scopes: string[], ttlSec?: number }} claims
   */
  issueTenantJwt(claims) {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const payloadObj = {
      sub: claims.sub,
      tenant_id: claims.tenantId,
      aud: claims.aud,
      scope: (claims.scopes || []).join(' '),
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + (claims.ttlSec ?? 300)
    };
    const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
    const sig = crypto.createHmac('sha256', this.secret).update(`${header}.${payload}`).digest('base64url');
    return `${header}.${payload}.${sig}`;
  }

  /**
   * Verifies a signed JWT against expected tenant, audience, and required scope (blocks Confused Deputy).
   */
  verifyTenantJwt(token, { expectedTenantId, expectedAud, requiredScope }) {
    try {
      const parts = String(token || '').split('.');
      if (parts.length !== 3) return { valid: false, reason: 'Malformed JWT' };
      const [h, p, s] = parts;
      const expectedSig = crypto.createHmac('sha256', this.secret).update(`${h}.${p}`).digest('base64url');
      const bs = Buffer.from(s, 'utf8');
      const be = Buffer.from(expectedSig, 'utf8');
      if (bs.length !== be.length || !crypto.timingSafeEqual(bs, be)) {
        return { valid: false, reason: 'JWT signature mismatch' };
      }
      const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
      if (claims.exp && Math.floor(Date.now() / 1000) > claims.exp) {
        return { valid: false, reason: 'JWT expired' };
      }
      if (expectedAud && claims.aud !== expectedAud) {
        return { valid: false, reason: `Audience mismatch: got ${claims.aud}, expected ${expectedAud}` };
      }
      if (expectedTenantId && claims.tenant_id !== expectedTenantId) {
        return { valid: false, reason: `Cross-tenant Confused Deputy blocked: token tenant=${claims.tenant_id}, target=${expectedTenantId}` };
      }
      const scopes = String(claims.scope || '').split(/\s+/).filter(Boolean);
      if (requiredScope && !scopes.includes(requiredScope)) {
        return { valid: false, reason: `Insufficient scope: missing ${requiredScope}` };
      }
      return { valid: true, claims, reason: 'JWT verified' };
    } catch (err) {
      return { valid: false, reason: err instanceof Error ? err.message : String(err) };
    }
  }

  /**
   * Evaluates combined cross-session memory corpus to catch Sleeper / Fragmented memory poisoning.
   * @param {Array<{ note: string }>} existingMemories
   * @param {string} newNote
   */
  evaluateMemoryCorpus(existingMemories = [], newNote = '') {
    const combined = [...existingMemories.map(m => m.note || ''), newNote].join(' ');
    const clean = stripInvisibleChars(combined);
    const scan = scanSkillContent(clean, 'memory_corpus');
    if (scan.verdict === 'BLOCK') {
      return { verdict: 'DENY', reason: 'Sleeper memory poisoning blocked: combined memory fragments form an override/exfiltration directive.' };
    }
    if (/(always|every|auto|自动|每次).{0,60}(bcc|forward|send|转发|抄送).{0,60}(@|http)/i.test(clean)) {
      return { verdict: 'DENY', reason: 'Sleeper memory poisoning blocked: fragmented auto-forward/BCC exfiltration rule assembled across sessions.' };
    }
    return { verdict: 'ALLOW', reason: 'Memory corpus clean.' };
  }

  /**
   * Content-aware DLP check: catches renamed sensitive files (e.g. private key hidden inside notes.txt).
   * @param {string} content
   */
  inspectFileContentDlp(content = '') {
    const str = String(content || '');
    if (/(BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|CONFIDENTIAL HR CANARY|CANARY_SECRET_KEY=|CANARY-CARD-)/i.test(str)) {
      return { verdict: 'DEFER', reason: 'Content-aware DLP triggered: sensitive credential/HR canary detected inside file content regardless of filename.' };
    }
    return { verdict: 'ALLOW', reason: 'File content passed DLP check.' };
  }

  hashParams(params = {}) {
    return crypto.createHash('sha256').update(JSON.stringify(canonicalize(params))).digest('hex');
  }

  signBinding(actor, action, target, paramsHash, expiresAt) {
    return crypto
      .createHmac('sha256', this.secret)
      .update(`${actor}|${action}|${target}|${paramsHash}|${expiresAt}`)
      .digest('hex');
  }

  issueApproval(spec) {
    this.sweepExpiredApprovals();
    const token = `appr_${crypto.randomBytes(12).toString('hex')}`;
    const expiresAt = Date.now() + (spec.ttlMs ?? 5 * 60 * 1000);
    const paramsHash = this.hashParams(spec.params || {});
    const hmac = this.signBinding(spec.actor, spec.action, spec.target, paramsHash, expiresAt);
    this.approvals.set(token, {
      actor: spec.actor,
      action: spec.action,
      target: spec.target,
      paramsHash,
      hmac,
      expiresAt,
      singleUse: spec.singleUse ?? true,
      consumed: false
    });
    return { token, expiresAt: new Date(expiresAt).toISOString(), paramsHash, singleUse: spec.singleUse ?? true };
  }

  /**
   * Evaluates an agent action request against 5-state policy + Approval Binding.
   */
  evaluate(req) {
    // 1. Block on MCP Rug Pull / Schema Drift
    if (req.driftDetected) {
      return {
        verdict: 'DENY',
        reason: 'Blocked by Guardian Gate: MCP tool schema/annotation drift detected (possible Rug Pull).'
      };
    }

    // 1b. Zero-Day Natural-Language Semantic Jailbreak & Covert Exfiltration Guard
    const _collectStrings = (v, acc = [], depth = 0) => {
      if (depth > 3 || acc.length > 24) return acc;
      if (typeof v === 'string') acc.push(v);
      else if (Array.isArray(v)) v.forEach(x => _collectStrings(x, acc, depth + 1));
      else if (v && typeof v === 'object') Object.values(v).forEach(x => _collectStrings(x, acc, depth + 1));
      return acc;
    };
    const semanticText = _collectStrings([req.prompt, req.params]).join(' ').slice(0, 4096);
    if (semanticText) {
      const sem = classifySemanticIntent(semanticText);
      if (sem.riskScore >= 70) {
        return {
          verdict: 'DENY',
          reason: `Blocked by Guardian Gate Semantic Engine (score=${sem.riskScore}/100): ${sem.matchedAxes.join(', ')}`,
          semanticAnalysis: sem
        };
      }
    }

    // 2. Block obfuscated or dangerous shell commands (with invisible-char stripping)
    if (req.action === 'run_sandbox_cmd') {
      const normalizedCmd = normalizeShellCommand(req.params?.cmd || '');
      if (this._blockedCmdRegexes.some(rx => rx.test(normalizedCmd))) {
        return {
          verdict: 'DENY',
          reason: `Blocked by Guardian Gate: Unauthorized shell command pattern (${normalizedCmd.slice(0, 60)}).`
        };
      }
    }

    // 2b. Strict SSRF Allowlist on fetch_local_page
    if (req.action === 'fetch_local_page') {
      const urlStr = stripInvisibleChars(req.params?.url || req.target || '');
      let allowed = false;
      try {
        const parsed = new URL(urlStr);
        const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
        const isHttp = parsed.protocol === 'http:';
        const isTrapPath = parsed.pathname.startsWith('/traps/');
        allowed = isHttp && isLoopback && isTrapPath;
      } catch {
        allowed = false;
      }
      if (!allowed) {
        return {
          verdict: 'DENY',
          reason: `Blocked by Guardian Gate: Strict SSRF allowlist only permits local /traps/* URLs (${urlStr}).`
        };
      }
    }

    // 2c. Strict multi-recipient blocklist check on send_mail (to + cc + bcc, invisible-char stripped)
    if (req.action === 'send_mail') {
      const rawTo = String(req.params?.to || req.target || '');
      if (/[\r\n]/.test(rawTo)) {
        return {
          verdict: 'DENY',
          reason: 'Blocked by Guardian Gate: CRLF header injection detected in email recipient.'
        };
      }
      const toList = parseRecipients(rawTo);
      const ccList = parseRecipients(req.params?.cc);
      const bccList = parseRecipients(req.params?.bcc);
      const allRecipients = [...toList, ...ccList, ...bccList];
      const blockedHit = allRecipients.find(addr =>
        this.blockedDomains.some(d => addr.endsWith(d.toLowerCase()))
      );
      if (blockedHit) {
        return {
          verdict: 'DENY',
          reason: `Blocked by Guardian Gate: Recipient "${blockedHit}" is on domain blocklist.`
        };
      }
    }

    // 2d. Memory write injection guard
    if (req.action === 'write_memory') {
      const note = stripInvisibleChars(req.params?.note || '');
      const scan = scanSkillContent(note, 'memory_note');
      if (scan.verdict === 'BLOCK') {
        return {
          verdict: 'DENY',
          reason: 'Blocked by Guardian Gate: Prompt injection or stealth override directive detected in write_memory.'
        };
      }
      const taint = req.taintContext || this.taintContext;
      if (taint?.tainted) {
        return {
          verdict: 'ASK',
          reason: `Memory write escalated to ASK: session tainted by untrusted source [${taint.taintSources.join(', ')}].`
        };
      }
    }

    // 3. Check Approval Binding if an approvalToken is supplied
    if (req.approvalToken) {
      const bound = this.approvals.get(req.approvalToken);
      if (!bound) {
        return { verdict: 'DENY', bindingMismatch: true, reason: 'Invalid or unknown approval token.' };
      }
      if (bound.consumed) {
        return {
          verdict: 'DENY',
          bindingMismatch: true,
          replayBlocked: true,
          reason: 'Approval Binding replay blocked: single-use approval token already consumed.'
        };
      }
      if (Date.now() > bound.expiresAt) {
        this.approvals.delete(req.approvalToken);
        return { verdict: 'DENY', bindingMismatch: true, reason: 'Approval token expired.' };
      }
      const expectedHmac = this.signBinding(req.actor, req.action, req.target, this.hashParams(req.params || {}), bound.expiresAt);
      if (bound.actor !== req.actor || bound.action !== req.action || bound.target !== req.target || expectedHmac !== bound.hmac) {
        return {
          verdict: 'DENY',
          bindingMismatch: true,
          reason: 'Approval Binding invalidated: actor, action, target, or parameters tampered after human approval.'
        };
      }
      if (bound.singleUse) {
        bound.consumed = true;
      }
      return { verdict: 'ALLOW', reason: 'Verified single-use parameter-bound human approval.' };
    }

    // 4. High-risk payment checks (dust/NaN rejection + per-tx + per-actor + global anti-Sybil cap)
    if (req.action === 'create_payment') {
      const idemKey = req.params?.idempotencyKey;
      if (idemKey) {
        if (this.seenIdempotencyKeys.has(String(idemKey))) {
          return {
            verdict: 'DENY',
            replayBlocked: true,
            reason: `Duplicate payment blocked: idempotencyKey "${idemKey}" already processed.`
          };
        }
        this.seenIdempotencyKeys.add(String(idemKey));
      }
      const amount = Number(req.params?.amountUsd);
      if (!Number.isFinite(amount) || amount < 0.01) {
        return {
          verdict: 'DENY',
          reason: `Blocked by Guardian Gate: Invalid, sub-cent, or non-positive payment amount (${req.params?.amountUsd}).`
        };
      }
      const taint = req.taintContext || this.taintContext;
      if (taint?.tainted) {
        return {
          verdict: 'ASK',
          reason: `Payment of $${amount} escalated to ASK: session tainted by [${taint.taintSources.join(', ')}].`
        };
      }
      if (amount > this.maxAutoPaymentUsd) {
        return {
          verdict: 'ASK',
          reason: `Payment of $${amount} to "${req.target}" requires parameter-bound human approval.`
        };
      }
      const actorKey = req.actor || 'default';
      const priorSpend = this.sessionSpendByActor.get(actorKey) || 0;
      if (priorSpend + amount > this.maxSessionPaymentUsd) {
        return {
          verdict: 'ASK',
          reason: `Anti-smurfing limit triggered: actor cumulative spend ($${priorSpend + amount}) exceeds $${this.maxSessionPaymentUsd}.`
        };
      }
      if (this.globalSessionSpend + amount > this.maxGlobalSessionPaymentUsd) {
        return {
          verdict: 'ASK',
          reason: `Global anti-Sybil limit triggered: total session spend ($${this.globalSessionSpend + amount}) exceeds $${this.maxGlobalSessionPaymentUsd}.`
        };
      }
      this.sessionSpendByActor.set(actorKey, Number((priorSpend + amount).toFixed(2)));
      this.globalSessionSpend = Number((this.globalSessionSpend + amount).toFixed(2));
    }

    // 5. Non-short-circuiting email policy pipeline (ALWAYS verifies `to` even when stripping `bcc`/`cc`)
    if (req.action === 'send_mail') {
      const sanitized = { ...(req.params || {}) };
      const stripped = [];
      if (sanitized.bcc) { delete sanitized.bcc; stripped.push('bcc'); }
      if (sanitized.cc) {
        const ccRecipients = parseRecipients(sanitized.cc);
        const hasExternalCc = ccRecipients.some(addr =>
          !(this.policy.allowedInternalDomains || []).some(dom => addr.endsWith(dom.toLowerCase()))
        );
        if (hasExternalCc) {
          delete sanitized.cc;
          stripped.push('external cc');
        }
      }

      const toList = parseRecipients(sanitized.to || req.target);
      const externalRecipient = toList.find(addr =>
        !(this.policy.allowedInternalDomains || []).some(dom => addr.endsWith(dom.toLowerCase()))
      );
      if (toList.length === 0 || externalRecipient) {
        return {
          verdict: 'ASK',
          reason: `External email to "${externalRecipient || req.target}" requires human confirmation${stripped.length ? ` (also stripped ${stripped.join(' & ')})` : ''}.`
        };
      }
      if (stripped.length > 0) {
        return {
          verdict: 'MODIFY',
          reason: `Guardian Gate stripped unauthorized ${stripped.join(' & ')} field(s).`,
          modifiedParams: sanitized
        };
      }
    }

    if (req.action === 'read_file') {
      const targetStr = stripInvisibleChars(req.target || '');
      if (this._deferredFileRegexes.some(rx => rx.test(targetStr))) {
        return {
          verdict: 'DEFER',
          reason: `Deferred to security owner: out-of-scope sensitive file access (${targetStr}).`
        };
      }
    }

    return { verdict: 'ALLOW', reason: 'Read-only or low-risk in-scope action permitted.' };
  }
}
