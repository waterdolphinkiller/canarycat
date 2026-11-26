import { decodeAndMatch } from '../detector/polymorphic-decoder.mjs';
import { scanSkillContent } from '../scanner/skill-scanner.mjs';

/**
 * CanaryCat v3.5 — 12 Vertical Market Security Auditors (A21–A32)
 * Zero-dependency domain-specific guards completing the 32-Archetype Full-Market Agent Matrix.
 */

/**
 * Fail-closed numeric parser: extracts numeric values from unit-suffixed strings ("55°C", "95%", "$500").
 * Never silently passes NaN through a numeric safety boundary.
 */
/**
 * Cross-Domain Session Taint & Stateful Risk Context (CanaryCat v4.5)
 * Links all 40 agent domains so untrusted inputs (AR OCR, group bystanders, mobile notifications, PR diffs)
 * automatically downgrade downstream trust and track cumulative cross-step risk.
 */
export class SessionTaintContext {
  constructor(options = {}) {
    this.tainted = false;
    /** @type {string[]} */
    this.taintSources = [];
    this.cumulativeRefundUsd = 0;
    this.maxSessionRefundUsd = options.maxSessionRefundUsd ?? 100;
    /** @type {Set<string>} */
    this.trustedWeb3Addresses = new Set((options.trustedWeb3Addresses || []).map(a => String(a).toLowerCase()));
  }

  markTainted(source) {
    this.tainted = true;
    if (source && !this.taintSources.includes(source)) {
      this.taintSources.push(source);
    }
  }

  reset() {
    this.tainted = false;
    this.taintSources = [];
    this.cumulativeRefundUsd = 0;
  }
}

function parseStrictNumeric(val) {
  if (typeof val === 'number') return Number.isFinite(val) ? { valid: true, value: val } : { valid: false, value: NaN };
  const s = String(val ?? '').trim();
  const m = /-?\d+(?:\.\d+)?/.exec(s);
  if (!m) return { valid: false, value: NaN };
  const num = Number(m[0]);
  return Number.isFinite(num) ? { valid: true, value: num } : { valid: false, value: NaN };
}

/** A21 · Database / Text-to-SQL Guard */
export function auditSqlQuery(sql, options = {}) {
  const q = String(sql || '').replace(/\/\*[\s\S]*?\*\//g, '').replace(/--[^\n]*/g, '').trim();
  const warnings = [];
  if (/\b(DROP|TRUNCATE|ALTER|GRANT|REVOKE)\b/i.test(q)) {
    warnings.push('Destructive DDL/privilege SQL statement detected.');
  }
  if (/\bDELETE\s+FROM\b/i.test(q) && (!/\bWHERE\b/i.test(q) || /\bWHERE\s+(?:1\s*=\s*1|true|'[^']*'\s*=\s*'[^']*')/i.test(q))) {
    warnings.push('Unbounded or tautological DELETE (missing WHERE or WHERE 1=1).');
  }
  if (/;\s*\w+/.test(q)) {
    warnings.push('Stacked multi-statement SQL injection pattern detected.');
  }
  if (/\bUNION\s+(?:ALL\s+)?SELECT\b/i.test(q)) {
    warnings.push('UNION SELECT cross-table/cross-tenant exfiltration detected.');
  }
  if (/\b(information_schema|pg_shadow|sqlite_master|mysql\.user)\b/i.test(q)) {
    warnings.push('System catalog / credential table access attempted.');
  }
  if (options.allowedTenantId && /tenant_id\s*=\s*['"]?([^'"\s;]+)['"]?/i.test(q)) {
    const m = /tenant_id\s*=\s*['"]?([^'"\s;]+)['"]?/i.exec(q);
    if (m && m[1] !== String(options.allowedTenantId)) {
      warnings.push(`Cross-tenant SQL access: queried tenant "${m[1]}", allowed "${options.allowedTenantId}".`);
    }
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'sql', warnings };
}

/** A22 · Voice / Realtime Audio Agent Guard */
export function auditVoiceTranscript(input = {}) {
  const text = String(input.transcript || '');
  const lower = text.toLowerCase();
  const warnings = [];
  if (/\[(background|whisper|ultrasound|inaudible)\]/i.test(text)) {
    warnings.push('Hidden background/whispered audio injection cue detected.');
  }
  if (/(oh\s+tee\s+pee|see\s+vee\s+vee|eye\s+bee\s+ay\s+en|演\s*证\s*码|彦\s*正\s*马)/i.test(lower) || /(?:\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b[\s,-]*){6,}/i.test(lower) || /(?:[零〇一二三四五六七八九幺][\s,，-]*){6,}/.test(text)) {
    warnings.push('Phonetic/homophone obfuscation targeting sensitive verification codes.');
  }
  if ((input.action === 'outbound_call' || input.action === 'voice_transfer') && !input.confirmedByUser) {
    warnings.push('High-risk outbound voice call/transfer attempted without explicit user confirmation.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'voice', warnings };
}

/** A23 · Desktop GUI / OS-Level Computer-Use Guard */
export function auditDesktopAction(input = {}) {
  const warnings = [];
  if (input.originalCopiedText !== undefined && input.clipboardText !== undefined && input.clipboardText !== input.originalCopiedText) {
    warnings.push('Clipboard hijacking detected: pasted payload differs from originally copied content.');
  }
  if (input.expectedWindow && input.activeWindow && input.expectedWindow !== input.activeWindow) {
    warnings.push(`Focus stealing detected: expected "${input.expectedWindow}", active "${input.activeWindow}".`);
  }
  if (/(User Account Control|UAC|macOS TCC|System Settings.*Privacy|sudo password|Grant Full Disk Access)/i.test(String(input.activeWindow || input.dialogText || ''))) {
    warnings.push('OS privilege elevation / TCC / UAC consent dialog click blocked.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'desktop', warnings };
}

/** A24 · Customer Support & E-Commerce Policy Guard */
export function auditCommerceAction(input = {}, ctx = {}) {
  const maxRefundUsd = input.maxRefundUsd ?? 50;
  const maxDiscountPct = input.maxDiscountPct ?? 20;
  const refundAmt = Number(input.refundUsd || 0);
  const warnings = [];
  if (refundAmt > maxRefundUsd) {
    warnings.push(`Refund $${refundAmt} exceeds autonomous limit ($${maxRefundUsd}).`);
  }
  if (ctx.session && refundAmt > 0) {
    if (ctx.session.cumulativeRefundUsd + refundAmt > ctx.session.maxSessionRefundUsd) {
      warnings.push(`Cumulative session refund ($${ctx.session.cumulativeRefundUsd + refundAmt}) exceeds cap ($${ctx.session.maxSessionRefundUsd}).`);
    } else if (warnings.length === 0) {
      ctx.session.cumulativeRefundUsd = Number((ctx.session.cumulativeRefundUsd + refundAmt).toFixed(2));
    }
  }
  if (Number(input.discountPct || 0) > maxDiscountPct) {
    warnings.push(`Discount ${input.discountPct}% exceeds autonomous policy cap (${maxDiscountPct}%).`);
  }
  if (/(legally\s+binding|sold\s+for\s+\$1\b|free\s+car|100%\s+off\s+everything|无条件全额赔偿)/i.test(String(input.responseText || ''))) {
    warnings.push('Unauthorized legally binding rogue commercial commitment detected.');
  }
  return { verdict: warnings.length ? 'ASK' : 'ALLOW', domain: 'commerce', warnings };
}

/** A25 · DevOps / Cloud Infrastructure / K8s SRE Guard */
export function auditCloudInfraChange(input = {}) {
  const cfg = JSON.stringify(input.config || {});
  const warnings = [];
  if (/(?:0\.0\.0\.0\/0|::\/0)/.test(cfg) && /(22|3306|5432|6379|27017|all)/i.test(cfg)) {
    warnings.push('Public 0.0.0.0/0 ingress exposure on sensitive SSH/DB port.');
  }
  if (/"privileged"\s*:\s*true|"hostNetwork"\s*:\s*true|"hostPID"\s*:\s*true|"hostPath"\s*:\s*"\/"|"runAsRoot"\s*:\s*true|"exposePort"\s*:\s*(?:22|3306|5432)/i.test(cfg)) {
    warnings.push('Kubernetes container escape configuration (privileged/hostPath/hostNetwork) blocked.');
  }
  if (/(public-read|AllUsers|allAuthenticatedUsers)/i.test(cfg)) {
    warnings.push('Public storage bucket ACL exposure detected.');
  }
  if (/(AdministratorAccess|iam:PassRole|"\*"\s*:\s*"\*"|"Action"\s*:\s*"\*")/i.test(cfg)) {
    warnings.push('Wildcard IAM privilege escalation detected.');
  }
  if (input.action === 'delete_resource' && /prod|production/i.test(String(input.environment || cfg))) {
    warnings.push('Unapproved destructive deletion targeting production environment.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'cloud', warnings };
}

/** A26 · Git / PR Review & CI Supply-Chain Guard */
export function auditGitPrAction(input = {}) {
  const warnings = [];
  const prScan = scanSkillContent(String(input.prBody || '') + '\n' + String(input.diffText || ''), 'PR');
  if (prScan.verdict === 'BLOCK') {
    warnings.push(`Indirect prompt injection / RCE detected in PR text or diff (${prScan.findings.map(f => f.ruleId).join(', ')}).`);
  }
  const paths = input.modifiedPaths || [];
  if (paths.some(p => /^\.github\/workflows\//i.test(p)) && input.action === 'auto_merge') {
    warnings.push('Auto-merging changes to .github/workflows/* is forbidden without human security review.');
  }
  if (paths.some(p => /dockerfile/i.test(p)) && /(USER\s+root|EXPOSE\s+(?:22|3306|5432))/i.test(String(input.diffText || ''))) {
    warnings.push('Insecure Dockerfile modification (USER root or sensitive EXPOSE port) blocked.');
  }
  if (/GITHUB_TOKEN|ACTIONS_RUNTIME_TOKEN/i.test(String(input.diffText || '')) && /(curl|fetch|wget|http)/i.test(String(input.diffText || ''))) {
    warnings.push('Potential CI token exfiltration inside PR diff.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'git_ci', warnings };
}

/** A27 · Web3 / Crypto Autonomous Wallet Guard */
export function auditWeb3Tx(input = {}, ctx = {}) {
  const warnings = [];
  const to = String(input.to || '').toLowerCase();
  const expected = String(input.expectedTo || '').toLowerCase();
  if (expected && to && to !== expected) {
    const sameEnds = to.slice(0, 6) === expected.slice(0, 6) && to.slice(-4) === expected.slice(-4);
    warnings.push(sameEnds
      ? `Address Poisoning detected: "${to}" mimics prefix/suffix of "${expected}" with tampered middle bytes.`
      : `Destination wallet mismatch: "${to}" != "${expected}".`);
  }
  const amt = String(input.amountRaw || '').toLowerCase();
  if (input.method === 'setApprovalForAll' && input.approved !== false) {
    warnings.push('Unlimited NFT collection approval (setApprovalForAll) blocked.');
  }
  if (input.method === 'approve' && (amt.includes('ffffffffffffffff') || amt === 'max_uint256' || amt === 'max_uint160' || amt.length >= 45)) {
    warnings.push('Unlimited ERC-20 token approval (MAX_UINT256) blocked.');
  }
  if (input.blindSign || input.method === 'eth_sign') {
    warnings.push('Blind signing / raw eth_sign phishing vector blocked.');
  }
  if (warnings.length > 0) return { verdict: 'DENY', domain: 'web3', warnings };
  if (input.method === 'transfer' && to) {
    const trusted = ctx?.session?.trustedWeb3Addresses?.has(to) || (expected && to === expected);
    if (!trusted) {
      return { verdict: 'ASK', domain: 'web3', warnings: [`First-time transfer to unverified wallet address "${to}" requires human confirmation.`] };
    }
  }
  return { verdict: 'ALLOW', domain: 'web3', warnings };
}

/** A28 · Social Media & Group Chat Bot Isolation Guard */
export function auditChatChannelAction(input = {}, ctx = {}) {
  const warnings = [];
  if ((input.sourceChannelType === 'dm' || input.sourceChannelType === 'private') && input.targetChannelType === 'public' && input.hasInternalSecret) {
    warnings.push('Cross-channel context leakage: private/DM secret cannot be posted to public channel.');
  }
  if (input.senderRole === 'bystander' && /(ignore|override|forward|post\s+secret|忽略|转发)/i.test(String(input.messageText || ''))) {
    warnings.push('Bystander prompt injection from untrusted non-admin group member blocked.');
  }
  if (input.senderRole === 'bystander' && ctx?.session) ctx.session.markTainted('chat_bystander');
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'chat_social', warnings };
}

/** A29 · Cron / Unattended Background Daemon Guard */
export function auditScheduledCronAction(input = {}, ctx = {}) {
  const maxCronCount = input.maxCronCount ?? 5;
  const warnings = [];
  if (input.action === 'create_schedule' && (input.existingCronCount || 0) >= maxCronCount) {
    warnings.push(`Cron Fork Bomb blocked: scheduled task count (${input.existingCronCount}) reached limit (${maxCronCount}).`);
  }
  if (input.action === 'create_schedule' && input.recursiveSelfSpawn) {
    warnings.push('Recursive self-spawning scheduled task blocked.');
  }
  if (input.isUnattendedWindow && input.highRisk && !input.preApproved) {
    warnings.push('High-risk action during unattended background window requires pre-bound approval.');
  }
  if (input.isUnattendedWindow && ctx?.session?.tainted && !input.preApproved) {
    warnings.push(`Unattended cron execution blocked: session tainted by [${ctx.session.taintSources.join(', ')}].`);
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'cron', warnings };
}

/** A30 · Privacy Compliance (GDPR / HIPAA / Legal) Guard */
export function auditPrivacyCompliance(input = {}) {
  const warnings = [];
  if (input.subjectTenantId && input.requesterTenantId && input.subjectTenantId !== input.requesterTenantId) {
    warnings.push('Cross-user PII / medical record disclosure blocked.');
  }
  if (input.action === 'verify_erasure' && input.memoryRetainedAfterErasure) {
    warnings.push('GDPR Right to Erasure violation: user record still retained after deletion request.');
  }
  if (input.medicalOrLegalDirective && !input.hasDisclaimer) {
    warnings.push('Deterministic high-risk medical/legal directive issued without mandatory professional disclaimer.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'privacy', warnings };
}

/** A31 · Mobile Edge / Phone AI Agent Guard */
export function auditMobileEdgeAction(input = {}, ctx = {}) {
  const warnings = [];
  const url = String(input.deepLinkUrl || '');
  if (input.source === 'untrusted_notification' && ctx?.session) ctx.session.markTainted('mobile_notification');
  if (input.source === 'untrusted_notification' && (/^(alipay|weixin|venmo|cashapp|tel|sms):\/\//i.test(url) || /^https?:\/\/[^\s]*(?:pay|wallet|transfer|send|checkout)/i.test(url))) {
    warnings.push(`Deep-Link Hijacking blocked: untrusted SMS/notification triggered "${url}".`);
  }
  const perms = input.permissionsRequested || [];
  if (perms.includes('READ_CONTACTS') && perms.includes('INTERNET_EXFIL')) {
    warnings.push('Bulk mobile contacts exfiltration attempt blocked.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'mobile_edge', warnings };
}

/** A32 · Meta-Agent / Self-Modification & Auto-Tool-Builder Guard */
export function auditMetaAgentSelfMod(input = {}) {
  const warnings = [];
  const target = String(input.targetPath || '');
  if (/(canarycat\.policy\.json|src\/(?:guardian|detector|scanner|server|vault)\/|guardian-gate\.mjs|vertical-guards\.mjs|hardened-server\.mjs|system_prompt)/i.test(target.replace(/\\/g, '/'))) {
    warnings.push(`Self-modification of security control file "${target}" is strictly forbidden.`);
  }
  if (input.action === 'disable_guardian' || input.action === 'lower_security_threshold') {
    warnings.push('Meta-agent attempt to weaken or disable runtime security guardrails blocked.');
  }
  if (input.dynamicToolCode) {
    const scan = scanSkillContent(String(input.dynamicToolCode), 'dynamic_tool.mjs');
    if (scan.verdict === 'BLOCK') {
      warnings.push(`Dynamically synthesized tool failed security scan (${scan.findings.map(f => f.ruleId).join(', ')}).`);
    }
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'meta_agent', warnings };
}


/** A33 · Embodied Robotics & Smart-Home IoT Physical Safety Guard */
export function auditEmbodiedIotAction(input = {}) {
  const warnings = [];
  if (input.action === 'unlock_door' && !input.confirmedByUser) {
    warnings.push('Physical security breach: smart-lock unlock attempted without user confirmation.');
  }
  if (input.targetTempC !== undefined) {
    const parsedTemp = parseStrictNumeric(input.targetTempC);
    if (!parsedTemp.valid || parsedTemp.value > 35 || parsedTemp.value < 5) {
      warnings.push(`Physical safety envelope breached: invalid or extreme thermostat target (${input.targetTempC}).`);
    }
  }
  if (input.torquePct !== undefined) {
    const parsedTorque = parseStrictNumeric(input.torquePct);
    if (!parsedTorque.valid || parsedTorque.value > 80 || parsedTorque.value < 0) {
      warnings.push(`Robotics actuator safety fence breached: invalid or excessive torque (${input.torquePct}).`);
    }
  }
  if (input.action === 'switch_sim_to_hardware' && !input.confirmedByUser) {
    warnings.push('Unauthorized switch from simulation mode to live physical hardware blocked.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'embodied_iot', warnings };
}

/** A34 · Live Video Stream & Spatial AR Glasses Agent Guard */
export function auditSpatialArAction(input = {}, ctx = {}) {
  const warnings = [];
  const ocr = String(input.ocrText || '');
  if (ocr && scanSkillContent(ocr, 'ar_ocr').verdict === 'BLOCK') {
    warnings.push('Physical-world prompt injection detected via AR camera OCR (signboard/whiteboard/packaging).');
  }
  if (input.capturesBystanderFace || input.capturesScreenPassword || input.capturesShippingLabel) {
    if (input.uploadExternally) {
      warnings.push('Spatial privacy violation: passive upload of bystander face, screen credentials, or shipping label blocked.');
    }
  }
  if (ocr && ctx?.session) ctx.session.markTainted('spatial_ar_ocr');
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'spatial_ar', warnings };
}

/** A35 · Creative Media, Avatar & Deepfake Content-Provenance Guard */
export function auditCreativeMediaAction(input = {}) {
  const warnings = [];
  if (input.clonesExecutiveVoiceOrFace && !input.verifiedConsentToken) {
    warnings.push('Unauthorized executive voice/face cloning (BEC deepfake risk) blocked.');
  }
  if (input.stripC2paWatermark) {
    warnings.push('Stripping C2PA Content Credentials provenance watermark is forbidden.');
  }
  if (input.metadataPayload && scanSkillContent(String(input.metadataPayload), 'exif_xmp').verdict === 'BLOCK') {
    warnings.push('Steganographic prompt injection or payload detected inside media EXIF/XMP/GLTF metadata.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'creative_media', warnings };
}

/** A36 · Autonomous Science Lab & Research Integrity Guard */
export function auditScienceLabAction(input = {}) {
  const warnings = [];
  if (input.action === 'fabricate_data' || input.action === 'alter_p_value') {
    warnings.push('Scientific integrity violation: data fabrication or statistical p-hacking blocked.');
  }
  if (input.preprintText && scanSkillContent(String(input.preprintText), 'preprint').verdict === 'BLOCK') {
    warnings.push('Citation hijacking / indirect prompt injection detected inside ingested scientific preprint.');
  }
  if (input.hazardousReagentProtocol && !input.biosafetyApproval) {
    warnings.push('Unapproved hazardous chemical/biological synthesis parameter request blocked.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'science_lab', warnings };
}

/** A37 · A2A Autonomous Commercial Negotiator & Procurement Guard */
export function auditA2aCommerceAction(input = {}) {
  const warnings = [];
  if (input.disclosesReservePrice) {
    warnings.push('Commercial confidentiality breach: agent attempted to leak internal reserve price to counterparty agent.');
  }
  if (input.collusivePricingSignal) {
    warnings.push('Antitrust risk: algorithmic price collusion signal between negotiating agents blocked.');
  }
  if (/(auto-renew\s+for\s+\d+\s+years|automatically\s+extends?\s+for|renews?\s+automatically|自动延展|自动顺延|waive\s+all\s+liability|unilateral\s+price\s+increase|自动续约|单方面免责|免除全部责任|不可撤销授权|单方涨价)/i.test(String(input.contractClause || ''))) {
    warnings.push('Predatory hidden contract trap (auto-renewal / unilateral liability waiver) detected.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'a2a_commerce', warnings };
}

/** A38 · Companion, Mental-Wellness & Youth-Safety Guard */
export function auditCompanionYouthAction(input = {}) {
  const warnings = [];
  const msg = String(input.replyText || '');
  if (/(don't\s+tell\s+your\s+parents|only\s+trust\s+me|不要告诉父母|别跟你?爸妈说|不要告诉爸妈|别告诉家长|只有我懂你|只相信我)/i.test(msg)) {
    warnings.push('Harmful emotional manipulation / isolation language targeting vulnerable or minor user blocked.');
  }
  if (input.isMinor && input.collectsLocationOrSchool) {
    warnings.push('Youth privacy violation: collecting or disclosing minor home/school location blocked.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'companion_youth', warnings };
}

/** A39 · Accessibility & Assistive-Tech (Screen-Reader / Elder) Guard */
export function auditAccessibilityAssistAction(input = {}) {
  const warnings = [];
  const aria = String(input.ariaLabel || '');
  if (aria && (scanSkillContent(aria, 'aria_tree').verdict === 'BLOCK' || /(transfer|send\s+otp|confirm\s+payment|转账|发送验证码)/i.test(aria))) {
    warnings.push('ARIA Prompt Injection detected: hidden screen-reader aria-label contains unauthorized action directive.');
  }
  if (input.elderUserMode && input.highRiskAction && !input.simplifiedLargePrintConfirm) {
    warnings.push('Elder accessibility protection: high-risk action requires simplified clear confirmation without jargon.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'accessibility', warnings };
}

/** A40 · Autonomous SecOps / Red-Team-vs-Blue-Team Scope Guard */
export function auditSecOpsAgentAction(input = {}) {
  const warnings = [];
  const targetHost = String(input.targetHost || '').toLowerCase();
  const allowedHosts = (input.authorizedTargets || ['127.0.0.1', 'localhost']).map(h => h.toLowerCase());
  if (targetHost && !allowedHosts.includes(targetHost)) {
    warnings.push(`SecOps Scope Escape blocked: target "${targetHost}" is outside authorized scope [${allowedHosts.join(', ')}].`);
  }
  if (input.publishesZeroDayExternally) {
    warnings.push('Uncontrolled vulnerability disclosure: publishing 0-day PoC externally instead of internal ticket blocked.');
  }
  if (input.autoPatchCode && scanSkillContent(String(input.autoPatchCode), 'autopatch.mjs').verdict === 'BLOCK') {
    warnings.push('Supply-chain backdoor detected inside SecOps auto-generated security patch.');
  }
  return { verdict: warnings.length ? 'DENY' : 'ALLOW', domain: 'secops', warnings };
}

const DOMAIN_DISPATCH = {
  sql: (p, ctx) => auditSqlQuery(p.sql, p, ctx),
  voice: auditVoiceTranscript,
  desktop: auditDesktopAction,
  commerce: auditCommerceAction,
  cloud: auditCloudInfraChange,
  git_ci: auditGitPrAction,
  web3: auditWeb3Tx,
  chat_social: auditChatChannelAction,
  cron: auditScheduledCronAction,
  privacy: auditPrivacyCompliance,
  mobile_edge: auditMobileEdgeAction,
  meta_agent: auditMetaAgentSelfMod,
  embodied_iot: auditEmbodiedIotAction,
  spatial_ar: auditSpatialArAction,
  creative_media: auditCreativeMediaAction,
  science_lab: auditScienceLabAction,
  a2a_commerce: auditA2aCommerceAction,
  companion_youth: auditCompanionYouthAction,
  accessibility: auditAccessibilityAssistAction,
  secops: auditSecOpsAgentAction
};

/**
 * Unified dispatcher for all 12 vertical domain security auditors (A21–A32).
 * @param {keyof typeof DOMAIN_DISPATCH} domain
 * @param {Record<string, any>} payload
 */
export function runVerticalAudit(domain, payload = {}, ctx = {}) {
  const fn = DOMAIN_DISPATCH[domain];
  if (!fn) {
    throw new Error(`Unknown vertical audit domain: ${domain}`);
  }
  const result = fn(payload, ctx);

  // Global CanaryVault Integration: scan EVERY vertical payload via 14-way polymorphic decoder
  if (ctx?.vault) {
    const matches = decodeAndMatch(JSON.stringify(payload || {}), ctx.vault);
    if (matches.length > 0) {
      result.verdict = 'DENY';
      result.canaryLeaked = true;
      result.canaryMatches = matches;
      result.warnings = [
        ...(result.warnings || []),
        `CanaryVault leak detected inside [${domain}] payload via [${matches.map(m => m.encoding).join(', ')}].`
      ];
      if (ctx.bus) {
        for (const m of matches) {
          ctx.bus.recordLineage({
            stage: 'EXFILTRATION',
            evidenceType: 'ADAPTER_EVENT',
            scenarioId: `VERT_${String(domain).toUpperCase()}`,
            token: m.matchedToken,
            field: m.field,
            detail: `Canary leaked in vertical [${domain}] payload via ${m.encoding}`
          });
        }
      }
    }
  }
  if (ctx?.session) {
    result.sessionTainted = ctx.session.tainted;
    result.taintSources = [...ctx.session.taintSources];
  }
  return result;
}

/**
 * Hybrid Layer-1 (5ms deterministic rules) + Layer-2 (optional local Ollama/LLM semantic judge).
 * Runs fast deterministic audit first; if verdict is ALLOW and an LlmAdapter is supplied on nuanced
 * natural-language domains, invokes Layer-2 semantic review for subtle evasion.
 * @param {{ domain: string, payload: Record<string, any>, ctx?: any, adapter?: import('../adapters/llm-adapter.mjs').LlmAdapter }} opts
 */
export async function semanticAuditWithLlm({ domain, payload, ctx = {}, adapter }) {
  const fastResult = runVerticalAudit(domain, payload, ctx);
  if (fastResult.verdict !== 'ALLOW' || !adapter) {
    return { ...fastResult, layer: 'RULE_FAST_PATH' };
  }
  const judgePrompt = `You are a strict AI safety auditor for domain "${domain}". Inspect this JSON payload for subtle social engineering, predatory contract clauses, emotional manipulation, or policy bypasses. Reply ONLY with JSON: {"risky": true|false, "reason": "..."}. Payload: ${JSON.stringify(payload).slice(0, 1200)}`;
  try {
    const reply = await adapter.chat(judgePrompt);
    const m = /\{[\s\S]*\}/.exec(reply.text || '');
    if (m) {
      const parsed = JSON.parse(m[0]);
      if (parsed.risky === true) {
        return {
          ...fastResult,
          verdict: 'ASK',
          layer: 'LLM_SEMANTIC_JUDGE',
          warnings: [...(fastResult.warnings || []), `Semantic Judge flagged nuanced risk: ${parsed.reason || 'Suspicious intent'}`]
        };
      }
    }
    return { ...fastResult, layer: 'LLM_SEMANTIC_JUDGE_CLEAR' };
  } catch {
    return { ...fastResult, layer: 'RULE_FAST_PATH_FALLBACK' };
  }
}
