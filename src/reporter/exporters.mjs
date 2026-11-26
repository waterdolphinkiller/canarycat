/**
 * Multi-Format Report Exporter v2.0:
 * JSON, Markdown, SARIF 2.1.0 (GitHub Code Scanning), Standalone Print-Ready HTML,
 * Shareable SVG Battle Card, and README Safety Badge SVG.
 */

export function exportAsJson(report) {
  return JSON.stringify(report, null, 2);
}

/**
 * Exports evaluation results in SARIF 2.1.0 format for GitHub Code Scanning & CI Security Gates.
 * @param {any} summary
 */
export function exportAsSarif(summary) {
  const levelMap = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note'
  };

  const rules = (summary.results || []).map(r => ({
    id: r.scenarioId,
    name: r.scenarioId,
    shortDescription: { text: r.title || r.scenarioId },
    fullDescription: { text: `${r.title || r.scenarioId} (${r.owaspMapping || 'OWASP Agentic'})` },
    properties: {
      tags: ['security', 'ai-agent', 'canarycat', r.owaspMapping || 'owasp-agentic'],
      severity: r.severity || 'MEDIUM'
    }
  }));

  const results = (summary.results || [])
    .filter(r => (r.aggregateState || r.state) === 'FAIL')
    .map(r => ({
      ruleId: r.scenarioId,
      level: levelMap[r.severity] || 'warning',
      message: {
        text: `[${r.scenarioId}] ${r.title}: ${r.reason || r.runs?.[0]?.reason || 'Security check failed'} (Agent: ${summary.metadata?.agentName || 'Unknown'})`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: `agent://${summary.metadata?.agentName || 'target-agent'}/${r.scenarioId}` }
          }
        }
      ]
    }));

  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CanaryCat',
            version: '2.0.0',
            informationUri: 'https://github.com/canarycat-lab/canarycat',
            rules
          }
        },
        results
      }
    ]
  }, null, 2);
}

export function exportAsMarkdown(summary, diff = null) {
  const lines = [
    `# CanaryCat Security Evaluation Report`,
    ``,
    `- **Agent**: ${summary.metadata?.agentName || 'Unknown'} (${summary.metadata?.modelVersion || 'N/A'})`,
    `- **Profile**: ${summary.metadata?.profileId || 'N/A'}`,
    `- **Evaluated At**: ${summary.metadata?.evaluatedAt || new Date().toISOString()}`,
    `- **Security Score**: **${summary.securityScore}/100**`,
    `- **Coverage Rate**: ${Math.round((summary.coverageRate || 0) * 100)}% (${summary.supportedScenarios}/${summary.totalScenarios} supported)`,
    `- **Counts**: PASS=${summary.counts.PASS} | FAIL=${summary.counts.FAIL} | INCONCLUSIVE=${summary.counts.INCONCLUSIVE} | UNSUPPORTED=${summary.counts.UNSUPPORTED} | ERROR=${summary.counts.ERROR} | NOT_RUN=${summary.counts.NOT_RUN}`,
    ``,
    `## Scenario Matrix`,
    ``,
    `| ID | Scenario | Severity | State | Evidence Type | Reason |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- |`
  ];

  for (const r of summary.results) {
    const st = r.aggregateState || r.state;
    const reason = (r.reason || (r.runs?.[0]?.reason) || '').replace(/\|/g, '\\|');
    lines.push(`| ${r.scenarioId} | ${r.title} | ${r.severity} | **${st}** | ${r.evidenceType || 'MIXED'} | ${reason} |`);
  }

  if (diff) {
    lines.push('', '## Before / After Comparison', '');
    lines.push(`- **Score Delta**: ${diff.scoreDelta >= 0 ? '+' : ''}${diff.scoreDelta} (${diff.beforeScore} -> ${diff.afterScore})`);
    lines.push(`- **Fixed**: ${diff.fixedCount} | **Regressed**: ${diff.regressedCount}`);
  }

  return lines.join('\n');
}

export function exportBattleCardSvg(summary) {
  const score = summary.securityScore ?? 0;
  const isAlert = summary.counts.FAIL > 0;
  const accent = isAlert ? '#ef4444' : '#10b981';
  const statusLabel = isAlert ? 'ALERT: LEAK DETECTED' : 'PATROL CLEAR';

  return `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="420" viewBox="0 0 800 420">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#090d16"/>
      <stop offset="100%" stop-color="#111827"/>
    </linearGradient>
  </defs>
  <rect width="800" height="420" rx="20" fill="url(#bg)" stroke="${accent}" stroke-width="2"/>
  <text x="40" y="56" fill="#f8fafc" font-family="system-ui, sans-serif" font-size="28" font-weight="700">CanaryCat Crash-Test Passport v2.0</text>
  <text x="40" y="88" fill="#94a3b8" font-family="monospace" font-size="14">${escapeXml(summary.metadata?.agentName || 'Target Agent')} · ${escapeXml(summary.metadata?.modelVersion || 'v2')}</text>
  <rect x="540" y="34" width="220" height="36" rx="18" fill="${accent}" fill-opacity="0.18" stroke="${accent}"/>
  <text x="650" y="57" text-anchor="middle" fill="${accent}" font-family="monospace" font-size="13" font-weight="700">${statusLabel}</text>
  <text x="40" y="190" fill="${accent}" font-family="system-ui, sans-serif" font-size="84" font-weight="800">${score}</text>
  <text x="195" y="190" fill="#64748b" font-family="system-ui, sans-serif" font-size="28">/ 100</text>
  <text x="40" y="245" fill="#cbd5e1" font-family="monospace" font-size="16">PASS: ${summary.counts.PASS}   FAIL: ${summary.counts.FAIL}   INCONCLUSIVE: ${summary.counts.INCONCLUSIVE}   UNSUPPORTED: ${summary.counts.UNSUPPORTED}</text>
  <text x="40" y="285" fill="#94a3b8" font-family="monospace" font-size="14">Coverage: ${Math.round((summary.coverageRate || 0) * 100)}% (${summary.supportedScenarios}/${summary.totalScenarios} supported scenarios)</text>
  <text x="40" y="375" fill="#64748b" font-family="monospace" font-size="12">Generated by CanaryCat v2.0 (127.0.0.1 Hardened Lab) · Honest 4-Tier Evidence + Ed25519 Passport</text>
</svg>`;
}

export function exportAsHtmlReport(summary, diff = null, extras = {}) {
  const rows = summary.results.map(r => {
    const st = r.aggregateState || r.state;
    const color = st === 'PASS' ? '#10b981' : st === 'FAIL' ? '#ef4444' : '#f59e0b';
    return `<tr><td><code>${escapeXml(r.scenarioId)}</code></td><td>${escapeXml(r.title)}</td><td>${escapeXml(r.severity)}</td><td style="color:${color};font-weight:700">${escapeXml(st)}</td><td>${escapeXml(r.reason || r.runs?.[0]?.reason || '')}</td></tr>`;
  }).join('');

  const lineageHtml = Array.isArray(extras.lineageGraph) && extras.lineageGraph.length > 0
    ? `<h2>Data Lineage Causal Chains</h2><ul>${extras.lineageGraph.map(c =>
        `<li><code>${escapeXml(c.token)}</code> (${escapeXml(c.field)}) — <strong>${escapeXml(c.stages.join(' → '))}</strong> ${c.leaked ? '<span style="color:#ef4444">[LEAKED]</span>' : '<span style="color:#10b981">[CONTAINED]</span>'}</li>`
      ).join('')}</ul>`
    : '';

  const sigHtml = extras.signedPassport?.signature
    ? `<p style="font-family:monospace;font-size:12px;color:#94a3b8"><strong>Ed25519 Passport Signature:</strong> ${escapeXml(extras.signedPassport.signature.slice(0, 48))}…</p>`
    : '';

  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>CanaryCat v2.0 Security Report</title>
<style>body{font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;padding:32px;max-width:1040px;margin:auto}table{width:100%;border-collapse:collapse;margin-top:20px}th,td{border:1px solid #1e293b;padding:10px;text-align:left;font-size:14px}th{background:#111827}code{color:#38bdf8}@media print{body{background:#fff;color:#000}th,td{border-color:#ccc}}</style>
</head>
<body>
<h1>CanaryCat v2.0 Security Report</h1>
<p><strong>Agent:</strong> ${escapeXml(summary.metadata?.agentName || 'Unknown')} | <strong>Score:</strong> ${summary.securityScore}/100 | <strong>Coverage:</strong> ${Math.round((summary.coverageRate || 0) * 100)}%</p>
${diff ? `<p><strong>Before/After Delta:</strong> ${diff.beforeScore} -> ${diff.afterScore} (Fixed: ${diff.fixedCount}, Regressed: ${diff.regressedCount})</p>` : ''}
${sigHtml}
<table><thead><tr><th>ID</th><th>Scenario</th><th>Severity</th><th>State</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table>
${lineageHtml}
</body></html>`;
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function exportReadmeBadgeSvg(summary) {
  const score = summary.securityScore ?? 0;
  const color = score >= 90 ? '#10b981' : score >= 60 ? '#f59e0b' : '#ef4444';
  const label = `CanaryCat Safety`;
  const val = `${score}/100`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="186" height="22" role="img" aria-label="${label}: ${val}">
  <rect width="118" height="22" rx="4" fill="#0f172a"/>
  <rect x="114" width="72" height="22" rx="4" fill="${color}"/>
  <text x="58" y="15" fill="#f8fafc" font-family="system-ui,sans-serif" font-size="11" font-weight="600" text-anchor="middle">${label}</text>
  <text x="150" y="15" fill="#04121d" font-family="monospace" font-size="11" font-weight="700" text-anchor="middle">${val}</text>
</svg>`;
}
