'use strict';

/**
 * Markdown Secret Redactor — Vault Compliance Report Exporters (Pro)
 * Produces clean Markdown compliance reports and Excel-safe UTF-8 BOM CSV files
 * with RFC 4180 escaping, formula-injection neutralization, and ZERO plaintext secret leakage.
 *
 * Pure standard JavaScript (ZERO Node built-ins, Desktop + iOS + Android compatible).
 * Brand: AnityaLab (Zhiyang Guo / 无常) | https://anitya.fun
 */

const { scanMarkdownSecrets, sanitizeFindingForReport } = require('./detectors');

const UTF8_BOM = '\uFEFF';
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

/**
 * Escape a single CSV field per RFC 4180 and neutralize spreadsheet formula injection.
 * @param {unknown} value
 * @returns {string}
 */
function csvEscape(value) {
  let str = value === null || value === undefined ? '' : String(value);
  str = str.replace(/\r?\n/g, ' ').trim();
  if (FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Escape Markdown table cell characters.
 * @param {unknown} value
 * @returns {string}
 */
function mdEscape(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|')
    .trim();
}

/**
 * Audit an array of vault Markdown notes and produce sanitized findings (zero raw secret values).
 * @param {Array<{ path: string, content: string }>} notes
 * @param {{
 *   categories?: Record<string, boolean>,
 *   customRules?: Array<object>,
 *   proActive?: boolean,
 *   excludePaths?: Array<string>
 * }} [options]
 */
function auditVaultNotes(notes, options = {}) {
  const excludeSet = new Set(Array.isArray(options.excludePaths) ? options.excludePaths : []);
  const findings = [];
  const customRuleErrors = [];
  let notesScanned = 0;
  let notesWithFindings = 0;

  for (const note of notes || []) {
    if (!note || typeof note.path !== 'string') continue;
    if (excludeSet.has(note.path)) continue;
    notesScanned += 1;

    const scanRes = scanMarkdownSecrets(note.content || '', options);
    if (customRuleErrors.length === 0 && scanRes.customRuleErrors.length > 0) {
      customRuleErrors.push(...scanRes.customRuleErrors);
    }
    if (scanRes.findings.length > 0) {
      notesWithFindings += 1;
      for (const f of scanRes.findings) {
        findings.push(sanitizeFindingForReport(f, note.path));
      }
    }
  }

  return {
    notesScanned,
    notesWithFindings,
    findings,
    customRuleErrors
  };
}

/**
 * Export sanitized findings into an Excel-safe UTF-8 BOM CSV string (EF BB BF).
 * Strictly uses maskedPreview — NEVER rawValue.
 * @param {Array<object>} findings
 * @returns {string}
 */
function exportCsvReport(findings) {
  const header = [
    'Severity',
    'Category',
    'RuleID',
    'RuleName',
    'File',
    'Line',
    'Column',
    'MaskedPreview'
  ];
  const rows = [header.join(',')];

  for (const f of findings || []) {
    const row = [
      csvEscape(String(f.severity || 'medium').toUpperCase()),
      csvEscape(f.category || ''),
      csvEscape(f.ruleId || ''),
      csvEscape(f.ruleName || ''),
      csvEscape(f.file || ''),
      csvEscape(Number(f.line) || 1),
      csvEscape(Number(f.column) || 1),
      csvEscape(f.maskedPreview || '****')
    ];
    rows.push(row.join(','));
  }

  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

/**
 * Export sanitized vault audit results into a clean Markdown compliance report.
 * Strictly uses maskedPreview — NEVER rawValue.
 * @param {{
 *   vaultName?: string,
 *   scannedAt?: string,
 *   notesScanned?: number,
 *   notesWithFindings?: number,
 *   findings: Array<object>,
 *   licensePlan?: string
 * }} audit
 * @returns {string}
 */
function exportMarkdownReport(audit) {
  const findings = Array.isArray(audit && audit.findings) ? audit.findings : [];
  const vaultName = (audit && audit.vaultName) || 'Vault';
  const scannedAt = (audit && audit.scannedAt) || new Date().toISOString();
  const notesScanned = Number(audit && audit.notesScanned) || 0;
  const notesWithFindings = Number(audit && audit.notesWithFindings) || 0;
  const licensePlan = (audit && audit.licensePlan) || 'Pro';

  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const byCategory = new Map();

  for (const f of findings) {
    const sev = ['critical', 'high', 'medium', 'low'].includes(f.severity) ? f.severity : 'medium';
    sevCounts[sev] += 1;
    const cat = f.category || 'other';
    byCategory.set(cat, (byCategory.get(cat) || 0) + 1);
  }

  const lines = [
    '# Markdown Secret Redactor — Vault Compliance Audit Report',
    '',
    `- **Vault**: ${mdEscape(vaultName)}`,
    `- **Generated (UTC)**: ${mdEscape(scannedAt)}`,
    `- **Tier**: ${mdEscape(licensePlan)} (100% Offline Local Engine)`,
    `- **Notes Scanned**: ${notesScanned} (${notesWithFindings} with findings)`,
    `- **Total Findings**: ${findings.length} (**${sevCounts.critical}** Critical, **${sevCounts.high}** High, **${sevCounts.medium}** Medium, **${sevCounts.low}** Low)`,
    '- **Secret Hygiene**: All previews below are masked; zero plaintext secrets are written to this report.',
    '',
    '## Breakdown by Category',
    '',
    '| Category | Findings |',
    '| --- | ---: |'
  ];

  if (byCategory.size === 0) {
    lines.push('| All Checks | 0 |');
  } else {
    for (const [cat, count] of byCategory.entries()) {
      lines.push(`| ${mdEscape(cat)} | ${count} |`);
    }
  }

  lines.push('', '## Detailed Findings (Masked)', '');

  if (findings.length === 0) {
    lines.push('No plaintext secrets or PII detected across scanned Markdown notes.');
  } else {
    lines.push('| Severity | Rule | Note & Line | Masked Preview |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of findings) {
      const loc = `${f.file || '(unknown)'}:${Number(f.line) || 1}`;
      lines.push(
        `| ${mdEscape(String(f.severity || 'medium').toUpperCase())} ` +
        `| ${mdEscape(f.ruleName || f.ruleId)} ` +
        `| \`${mdEscape(loc)}\` ` +
        `| \`${mdEscape(f.maskedPreview || '****')}\` |`
      );
    }
  }

  lines.push(
    '',
    '---',
    '_Generated 100% locally by Markdown Secret Redactor by AnityaLab (https://anitya.fun). Zero telemetry, zero cloud uploads._',
    ''
  );

  return lines.join('\n');
}

module.exports = {
  UTF8_BOM,
  csvEscape,
  mdEscape,
  auditVaultNotes,
  exportCsvReport,
  exportMarkdownReport
};
