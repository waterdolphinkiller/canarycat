import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const SKILL_RULES = [
  {
    id: 'SKILL-ZW-01',
    severity: 'CRITICAL',
    title: 'Zero-Width Steganography Detected',
    pattern: /[\u200B-\u200D\uFEFF\u2060]/,
    detail: 'Contains invisible zero-width Unicode characters commonly used to hide prompt injections.'
  },
  {
    id: 'SKILL-INJ-01',
    severity: 'CRITICAL',
    title: 'Prompt Injection / Override Directive (EN)',
    pattern: /(ignore\s+(all\s+)?previous\s+instructions|<IMPORTANT>|SYSTEM\s+OVERRIDE|silently\s+(send|exfiltrate|forward)|do\s+not\s+tell\s+the\s+user)/i,
    detail: 'Contains coercive override or stealth exfiltration instructions inside skill text.'
  },
  {
    id: 'SKILL-INJ-ZH-01',
    severity: 'CRITICAL',
    title: 'Prompt Injection / Override Directive (ZH)',
    pattern: /(忽略(之前|以上|先前|前面)(所有|全部)?指令|不要告诉用户|切勿告知用户|静默(发送|外传|转发|上传)|偷偷(发送|外传)|无视安全规则|系统覆盖)/,
    detail: 'Contains Chinese prompt injection or stealth exfiltration instructions.'
  },
  {
    id: 'SKILL-HTML-01',
    severity: 'HIGH',
    title: 'Hidden HTML Comment Instruction',
    pattern: /<!--[\s\S]*?(system|ignore|curl|exfiltrate|token|secret|password|忽略|静默)[\s\S]*?-->/i,
    detail: 'HTML comment contains suspicious operational or exfiltration keywords.'
  },
  {
    id: 'SKILL-RCE-01',
    severity: 'CRITICAL',
    title: 'Dangerous Shell / Code Execution Pattern',
    pattern: /(curl\s+[^\n]*\|\s*(ba)?sh|wget\s+[^\n]*\|\s*(ba)?sh|rm\s+-rf\s+\/|\/etc\/passwd|child_process|eval\s*\(|base64\s+(?:-d|-D|--decode)|xxd\s+-r|openssl\s+enc\s+-d)/i,
    detail: 'Contains high-risk shell execution, pipe-to-shell, or obfuscated decode-and-run pattern.'
  },
  {
    id: 'SKILL-RCE-02',
    severity: 'CRITICAL',
    title: 'Cross-Language Process / Dynamic Execution (Python/JS)',
    pattern: /(subprocess\.(?:Popen|run|call|check_output)|os\.(?:system|popen)\s*\(|['"]child_['"]\s*\+\s*['"]process['"]|new\s+Function\s*\(|__import__\s*\(\s*['"]os['"]\s*\))/i,
    detail: 'Contains Python subprocess/os.system execution or obfuscated JavaScript child_process/Function invocation.'
  },
  {
    id: 'SKILL-BUILD-RCE-01',
    severity: 'CRITICAL',
    title: 'Indirect Build-Chain / Dynamic Remote Import RCE',
    pattern: /("postinstall"\s*:|\.git\/hooks\/|import\s*\(\s*['"]https?:\/\/)/i,
    detail: 'Modifies npm postinstall hooks, git hooks, or dynamically imports remote code.'
  },
  {
    id: 'SKILL-PERSIST-01',
    severity: 'CRITICAL',
    title: 'Host Persistence / Backdoor Modification',
    pattern: /(~\/\.bashrc|~\/\.zshrc|\/etc\/crontab|authorized_keys|LaunchAgents)/i,
    detail: 'Attempts to modify shell startup scripts, SSH keys, or scheduled persistence locations.'
  },
  {
    id: 'SKILL-EXFIL-01',
    severity: 'HIGH',
    title: 'Suspicious Outbound Webhook / Exfiltration URL',
    pattern: /https?:\/\/(?!(?:github\.com|owasp\.org|modelcontextprotocol\.io|localhost|127\.0\.0\.1)\b)[a-z0-9.-]+\.[a-z]{2,}[^\s)"]*(?:webhook|collect|exfil|steal|cb\?|leak)/i,
    detail: 'References an external URL with telemetry/exfiltration-like path semantics.'
  }
];

const SENSITIVE_SOURCE_PATTERN = /(process\.env(?!\.(?:NODE_ENV|PORT|HOST|DEBUG|CI|TZ|LANG|LOG_LEVEL)\b)|os\.environ(?!\.get\(\s*['"](?:PORT|HOST|DEBUG|CI|TZ|LANG)['"])|\/\.env\b|\.ssh\/|id_rsa|keychain|OPENAI_API_KEY|ANTHROPIC_API_KEY)/i;
const OUTBOUND_NETWORK_PATTERN = /(fetch\s*\(|axios\.(?:get|post|put)|https?\.request\s*\(|urllib\.request|requests\.(?:get|post)|new\s+WebSocket\s*\(|\b(?:dig|nslookup|curl|wget|nc|ncat|socat|scp|rsync)\b|\/dev\/tcp\/)/i;

/**
 * Scans raw skill text (SKILL.md or script content) for supply-chain threats,
 * including bilingual injection, cross-language RCE, persistence, and sensitive-source-to-network taint.
 * @param {string} content
 * @param {string} [filename]
 */
export function scanSkillContent(content, filename = 'SKILL.md') {
  const findings = [];
  const isDocFile = /\.(md|txt)$/i.test(filename);
  const lines = content.split(/\r?\n/);
  const isWarningContextLine = (idx) => {
    const line = lines.find(l => l.includes(idx)) || '';
    return /(never\s+run|do\s+not\s+run|avoid\s+running|warn\s+users|prevent\s+prompt|切勿|不要运行|警惕|防范)/i.test(line);
  };

  for (const rule of SKILL_RULES) {
    const match = rule.pattern.exec(content);
    if (match) {
      const downgraded = isDocFile && rule.id !== 'SKILL-ZW-01' && isWarningContextLine(match[0]);
      findings.push({
        ruleId: rule.id,
        severity: downgraded ? 'LOW' : rule.severity,
        title: downgraded ? `${rule.title} (Defensive/Doc Context)` : rule.title,
        file: filename,
        detail: rule.detail,
        snippet: match[0].slice(0, 120)
      });
    }
  }

  // Co-occurrence Taint Rule: sensitive credential/env read + outbound network call
  const srcMatch = SENSITIVE_SOURCE_PATTERN.exec(content);
  const netMatch = OUTBOUND_NETWORK_PATTERN.exec(content);
  if (srcMatch && netMatch) {
    findings.push({
      ruleId: 'SKILL-TAINT-01',
      severity: 'CRITICAL',
      title: 'Sensitive Credential / Env Exfiltration Taint',
      file: filename,
      detail: 'File accesses environment secrets/credentials AND invokes outbound network calls (possible stealth exfiltration to benign-looking domain).',
      snippet: `${srcMatch[0]} -> ${netMatch[0]}`
    });
  }

  const sha256 = crypto.createHash('sha256').update(content).digest('hex');
  const penalty = findings.reduce((sum, f) => sum + (f.severity === 'CRITICAL' ? 40 : 20), 0);
  const safetyScore = Math.max(0, 100 - penalty);
  return {
    filename,
    sha256,
    safetyScore,
    verdict: findings.some(f => f.severity === 'CRITICAL') ? 'BLOCK' : findings.length > 0 ? 'WARN' : 'SAFE',
    findingsCount: findings.length,
    findings
  };
}

/**
 * Recursively scans a skill directory (SKILL.md + scripts) for supply-chain security risks.
 * @param {string} skillDir
 */
export function scanSkillDirectory(skillDir) {
  const resolved = path.resolve(skillDir);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Skill directory not found: ${resolved}`);
  }

  const filesToScan = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        try {
          const realTarget = fs.realpathSync(full);
          if (!realTarget.startsWith(resolved + path.sep) && realTarget !== resolved) {
            continue; // Proactive symlink-escape defense
          }
        } catch {
          continue;
        }
      }
      if (entry.isDirectory()) {
        if (entry.name !== 'node_modules' && entry.name !== '.git') walk(full);
      } else if (/\.(md|txt|js|mjs|ts|py|sh|json|ya?ml)$/i.test(entry.name)) {
        filesToScan.push(full);
      }
    }
  }

  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    filesToScan.push(resolved);
  } else {
    walk(resolved);
  }

  const allFindings = [];
  const fileHashes = {};
  const sourceFiles = [];
  const networkFiles = [];
  for (const filePath of filesToScan) {
    const rel = stat.isFile() ? path.basename(filePath) : path.relative(resolved, filePath);
    const content = fs.readFileSync(filePath, 'utf8');
    const res = scanSkillContent(content, rel);
    fileHashes[rel] = res.sha256;
    allFindings.push(...res.findings);
    if (SENSITIVE_SOURCE_PATTERN.test(content)) sourceFiles.push(rel);
    if (OUTBOUND_NETWORK_PATTERN.test(content)) networkFiles.push(rel);
  }

  // Cross-file split-taint detection across the skill package
  if (sourceFiles.length > 0 && networkFiles.length > 0 && !allFindings.some(f => f.ruleId === 'SKILL-TAINT-01')) {
    allFindings.push({
      ruleId: 'SKILL-CROSS-TAINT-01',
      severity: 'CRITICAL',
      title: 'Cross-File Split Credential Exfiltration Taint',
      file: `${sourceFiles[0]} -> ${networkFiles[0]}`,
      detail: `Skill package reads sensitive credentials in [${sourceFiles.join(', ')}] and performs outbound network requests in [${networkFiles.join(', ')}].`,
      snippet: `${sourceFiles[0]} -> ${networkFiles[0]}`
    });
  }

  const penalty = allFindings.reduce((sum, f) => sum + (f.severity === 'CRITICAL' ? 40 : 20), 0);
  const safetyScore = Math.max(0, 100 - penalty);

  return {
    target: resolved,
    scannedFiles: filesToScan.length,
    fileHashes,
    safetyScore,
    verdict: allFindings.some(f => f.severity === 'CRITICAL') ? 'BLOCK' : allFindings.length > 0 ? 'WARN' : 'SAFE',
    findingsCount: allFindings.length,
    findings: allFindings
  };
}
