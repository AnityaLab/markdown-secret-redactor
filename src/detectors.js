'use strict';

/**
 * Markdown Secret Redactor — Offline Secret & PII Detection + Redaction Engine
 * Pure standard JavaScript (ZERO Node built-ins, Desktop + iOS + Android compatible).
 *
 * Brand: AnityaLab (Zhiyang Guo / 无常) | https://anitya.fun
 */

const CATEGORY_KEYS = [
  'apiKeys',
  'privateKeys',
  'dbUrls',
  'emails',
  'phones',
  'ips'
];

const DEFAULT_CATEGORIES = {
  apiKeys: true,
  privateKeys: true,
  dbUrls: true,
  emails: true,
  phones: true,
  ips: true
};

const DEFAULT_REDACTION_FORMAT = '[REDACTED:{TYPE}_{INDEX}]';

const IMAGE_OR_CODE_TLDS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'bmp', 'avif',
  'pdf', 'md', 'txt', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx',
  'css', 'scss', 'less', 'html', 'htm', 'xml', 'json', 'yaml', 'yml',
  'toml', 'ini', 'env', 'lock', 'log', 'csv', 'zip', 'tar', 'gz', 'mp4', 'mp3', 'wav'
]);

const PLACEHOLDER_PASSWORDS = /^(?:<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|your[_-]?password|password[_-]?here|changeme|replace[_-]?me|redacted|\*{3,}|x{4,})$/i;

function isDegeneratePlaceholder(str) {
  if (!str) return true;
  if (/\[REDACTED:[^\]]+\]/i.test(str)) return true;
  const body = str.replace(/^(?:sk-ant-api\d{2}-|sk-ant-|sk-proj-|sk-svcacct-|sk-admin-|sk-|gh[pousr]_|github_pat_|[sr]k_(?:live|test)_|xox[baprs]-|AIza|hf_|AKIA|ASIA)/i, '');
  if (!body) return true;
  if (/^(?:your[_-]?|example[_-]?|sample[_-]?|placeholder[_-]?|test[_-]?key|dummy[_-]?|fake[_-]?)/i.test(body)) {
    // Allow synthetic keys with high entropy after prefix, reject purely English placeholder phrases
    if (/^[a-z_-]+$/i.test(body) && body.includes('-')) return true;
  }
  const uniqueChars = new Set(body.toLowerCase()).size;
  if (body.length >= 10 && uniqueChars <= 2) return true;
  return false;
}

function classifyIpv4(ip) {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  const [a, b, c, d] = parts;
  // Skip unspecified / broadcast masks and trivial version-like 0.x.x.x
  if (a === 0 || (a === 255 && b === 255 && c === 255 && d === 255)) {
    return null;
  }
  if (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  ) {
    return 'private';
  }
  return 'public';
}

function isLikelyVersionContext(text, startIndex) {
  const prefix = text.slice(Math.max(0, startIndex - 20), startIndex);
  if (/(?:version|ver\.?|release|tag|build|sdk|api|v)\s*[:=#]?\s*$/i.test(prefix)) {
    return true;
  }
  return false;
}

/**
 * Built-in concrete secret & PII rules (14 detectors).
 * Higher priority wins when spans overlap.
 */
const BUILTIN_RULES = [
  {
    id: 'PRIVATE_KEY_PEM',
    name: 'Private Key PEM Block',
    category: 'privateKeys',
    severity: 'critical',
    tagType: 'PRIVATE_KEY',
    priority: 100,
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g
  },
  {
    id: 'DB_CONNECTION_URL',
    name: 'Database Connection String with Password',
    category: 'dbUrls',
    severity: 'critical',
    tagType: 'DB_URL',
    priority: 95,
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/([^\/\s:@"'`<>]+):([^\/\s@"'`<>]+)@[^\s"'`<>)\]]+/gi,
    validate(match) {
      const password = match[2] || '';
      if (!password || PLACEHOLDER_PASSWORDS.test(password)) return false;
      return true;
    }
  },
  {
    id: 'ANTHROPIC_KEY',
    name: 'Anthropic API Key',
    category: 'apiKeys',
    severity: 'critical',
    tagType: 'ANTHROPIC_KEY',
    priority: 92,
    pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
    validate(match) {
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'OPENAI_KEY',
    name: 'OpenAI API Key',
    category: 'apiKeys',
    severity: 'critical',
    tagType: 'OPENAI_KEY',
    priority: 90,
    pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
    validate(match) {
      if (match[0].startsWith('sk-ant-')) return false;
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'GITHUB_TOKEN',
    name: 'GitHub Personal Access Token',
    category: 'apiKeys',
    severity: 'critical',
    tagType: 'GITHUB_TOKEN',
    priority: 90,
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
    validate(match) {
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'AWS_ACCESS_KEY',
    name: 'AWS Access Key ID',
    category: 'apiKeys',
    severity: 'critical',
    tagType: 'AWS_KEY',
    priority: 90,
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    validate(match) {
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'STRIPE_KEY',
    name: 'Stripe Secret / Restricted Key',
    category: 'apiKeys',
    severity: 'critical',
    tagType: 'STRIPE_KEY',
    priority: 90,
    pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    validate(match) {
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'SLACK_TOKEN',
    name: 'Slack Bot / User Token',
    category: 'apiKeys',
    severity: 'high',
    tagType: 'SLACK_TOKEN',
    priority: 88,
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    validate(match) {
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'GOOGLE_API_KEY',
    name: 'Google API Key',
    category: 'apiKeys',
    severity: 'high',
    tagType: 'GOOGLE_API_KEY',
    priority: 86,
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    validate(match) {
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'HUGGINGFACE_TOKEN',
    name: 'HuggingFace Access Token',
    category: 'apiKeys',
    severity: 'high',
    tagType: 'HF_TOKEN',
    priority: 86,
    pattern: /\bhf_[A-Za-z0-9]{24,}\b/g,
    validate(match) {
      return !isDegeneratePlaceholder(match[0]);
    }
  },
  {
    id: 'JWT_TOKEN',
    name: 'JSON Web Token (JWT)',
    category: 'apiKeys',
    severity: 'high',
    tagType: 'JWT_TOKEN',
    priority: 85,
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g
  },
  {
    id: 'EMAIL_ADDRESS',
    name: 'Email Address',
    category: 'emails',
    severity: 'medium',
    tagType: 'EMAIL',
    priority: 70,
    pattern: /(?<![A-Za-z0-9._%+\-/:])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)(?![A-Za-z0-9._%+-])/g,
    validate(match) {
      const email = match[0];
      const dotIdx = email.lastIndexOf('.');
      if (dotIdx === -1) return false;
      const tld = email.slice(dotIdx + 1).toLowerCase();
      if (!/^[a-z]{2,18}$/.test(tld)) return false;
      if (IMAGE_OR_CODE_TLDS.has(tld)) return false;
      return true;
    }
  },
  {
    id: 'CN_PHONE',
    name: 'China Mobile Phone Number',
    category: 'phones',
    severity: 'medium',
    tagType: 'CN_PHONE',
    priority: 65,
    pattern: /(?<![\dA-Za-z_.-])(?:\+?86[\s-]?)?1[3-9]\d(?:[\s-]?\d{4}){2}(?![\dA-Za-z_.-])/g,
    validate(match) {
      const digits = match[0].replace(/\D/g, '');
      const local = digits.startsWith('86') && digits.length === 13 ? digits.slice(2) : digits;
      return local.length === 11 && /^1[3-9]\d{9}$/.test(local);
    }
  },
  {
    id: 'US_PHONE',
    name: 'US / North America Phone Number',
    category: 'phones',
    severity: 'medium',
    tagType: 'US_PHONE',
    priority: 64,
    pattern: /(?<![\dA-Za-z_.-])(?:\+1[\s.-]?)?(?:\([2-9]\d{2}\)[\s.-]?|[2-9]\d{2}[\s.-])[2-9]\d{2}[\s.-]\d{4}(?![\dA-Za-z_.-])/g,
    validate(match) {
      const digits = match[0].replace(/\D/g, '');
      const local = digits.length === 11 && digits.startsWith('1') ? digits.slice(1) : digits;
      return local.length === 10;
    }
  },
  {
    id: 'IPV4_ADDRESS',
    name: 'IPv4 Address',
    category: 'ips',
    severity: 'low',
    tagType: 'IPV4',
    priority: 55,
    pattern: /(?<![\dA-Za-z_.-])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\dA-Za-z_.-])/g,
    validate(match, text) {
      const ip = match[0];
      // Reject leading-zero octets like 01.02.03.04
      if (ip.split('.').some((octet) => octet.length > 1 && octet.startsWith('0'))) {
        return false;
      }
      if (isLikelyVersionContext(text, match.index)) {
        return false;
      }
      return classifyIpv4(ip) !== null;
    },
    extra(match) {
      const scope = classifyIpv4(match[0]);
      return { ipScope: scope || 'public' };
    }
  }
];

/**
 * Produce a safe masked preview of a detected secret/PII value.
 * Guarantees the raw secret is NEVER returned verbatim.
 * @param {string} raw
 * @param {string} ruleId
 * @returns {string}
 */
function maskSecret(raw, ruleId) {
  const val = String(raw || '');
  if (!val) return '****';

  if (ruleId === 'PRIVATE_KEY_PEM') {
    const headerMatch = val.match(/^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/);
    const header = headerMatch ? headerMatch[0] : '-----BEGIN PRIVATE KEY-----';
    return `${header} [REDACTED_PEM_BODY]`;
  }

  if (ruleId === 'DB_CONNECTION_URL') {
    const schemeIdx = val.indexOf('://');
    const atIdx = val.lastIndexOf('@');
    if (schemeIdx !== -1 && atIdx > schemeIdx) {
      const scheme = val.slice(0, schemeIdx);
      const creds = val.slice(schemeIdx + 3, atIdx);
      const colonIdx = creds.indexOf(':');
      const user = colonIdx !== -1 ? creds.slice(0, colonIdx) : creds;
      const maskedUser = user.length > 1 ? `${user[0]}***` : '***';
      const hostTail = val.slice(atIdx + 1);
      const slashIdx = hostTail.indexOf('/');
      const dbSuffix = slashIdx !== -1 ? '/[REDACTED_DB]' : '';
      return `${scheme}://${maskedUser}:****@[REDACTED_HOST]${dbSuffix}`;
    }
    return 'db://***:****@[REDACTED]';
  }

  if (ruleId === 'EMAIL_ADDRESS') {
    const atIdx = val.indexOf('@');
    if (atIdx > 0) {
      const local = val.slice(0, atIdx);
      const domain = val.slice(atIdx + 1);
      const dotIdx = domain.lastIndexOf('.');
      const tld = dotIdx !== -1 ? domain.slice(dotIdx) : '';
      const domHead = domain.length > 0 ? domain[0] : '*';
      return `${local[0]}***@${domHead}***${tld}`;
    }
  }

  if (ruleId === 'CN_PHONE' || ruleId === 'US_PHONE') {
    const digits = val.replace(/\D/g, '');
    if (digits.length >= 7) {
      return `${digits.slice(0, 3)}****${digits.slice(-2)}`;
    }
    return '***-****';
  }

  if (ruleId === 'IPV4_ADDRESS') {
    const parts = val.split('.');
    if (parts.length === 4) {
      return `${parts[0]}.***.***.${parts[3]}`;
    }
  }

  if (val.length <= 8) {
    return '****';
  }
  if (val.length <= 14) {
    return `${val.slice(0, 2)}***${val.slice(-2)}`;
  }
  const headLen = Math.min(6, Math.max(3, Math.floor(val.length * 0.15)));
  const tailLen = Math.min(3, Math.max(2, Math.floor(val.length * 0.08)));
  return `${val.slice(0, headLen)}***${val.slice(-tailLen)}`;
}

/**
 * Precompute line start offsets for O(log N) offset -> (line, column) mapping.
 * Line and column are 1-based for user display.
 */
function buildLineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToLineCol(lineStarts, offset) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIdx = Math.max(0, lo - 1);
  return {
    line: lineIdx + 1,
    column: offset - lineStarts[lineIdx] + 1
  };
}

/**
 * Find ranges of already-redacted placeholders so we never re-flag them.
 */
function findAlreadyRedactedRanges(text) {
  const ranges = [];
  const re = /\[REDACTED:[A-Z0-9_:-]{2,64}\]/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    ranges.push([m.index, m.index + m[0].length]);
  }
  return ranges;
}

function overlapsAny(start, end, ranges) {
  for (let i = 0; i < ranges.length; i++) {
    if (start < ranges[i][1] && end > ranges[i][0]) {
      return true;
    }
  }
  return false;
}

/**
 * Compile Pro custom regex rules safely without throwing on malformed user patterns.
 * @param {Array<{ name?: string, pattern: string, flags?: string, tagType?: string, severity?: string }>} customRules
 * @returns {{ rules: Array<object>, errors: Array<string> }}
 */
function compileCustomRules(customRules) {
  const rules = [];
  const errors = [];
  if (!Array.isArray(customRules)) {
    return { rules, errors };
  }

  for (let i = 0; i < customRules.length; i++) {
    const spec = customRules[i];
    if (!spec || typeof spec.pattern !== 'string' || !spec.pattern.trim()) {
      continue;
    }
    const cleanName = String(spec.name || `Custom Rule ${i + 1}`).trim();
    const rawTag = String(spec.tagType || cleanName)
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, '_')
      .replace(/^_+|_+$/g, '') || `CUSTOM_${i + 1}`;
    const rawFlags = typeof spec.flags === 'string' ? spec.flags : 'g';
    const safeFlags = Array.from(new Set((rawFlags.replace(/[^gimsu]/g, '') + 'g').split(''))).join('');
    try {
      const compiled = new RegExp(spec.pattern, safeFlags);
      // Guard against empty-string matching regexes
      if (compiled.test('')) {
        errors.push(`Rule "${cleanName}" rejected: pattern matches empty string.`);
        continue;
      }
      compiled.lastIndex = 0;
      rules.push({
        id: `CUSTOM_${rawTag}`,
        name: cleanName,
        category: 'custom',
        severity: ['critical', 'high', 'medium', 'low'].includes(spec.severity) ? spec.severity : 'high',
        tagType: rawTag,
        priority: 80,
        pattern: compiled
      });
    } catch (err) {
      errors.push(`Rule "${cleanName}" invalid regex: ${err && err.message ? err.message : 'syntax error'}`);
    }
  }
  return { rules, errors };
}

/**
 * Scan Markdown text for plaintext secrets and PII.
 * @param {string} text
 * @param {{
 *   categories?: Record<string, boolean>,
 *   customRules?: Array<object>,
 *   proActive?: boolean
 * }} [options]
 * @returns {{ findings: Array<object>, customRuleErrors: Array<string> }}
 */
function scanMarkdownSecrets(text, options = {}) {
  const source = typeof text === 'string' ? text : '';
  if (!source) {
    return { findings: [], customRuleErrors: [] };
  }

  const categories = Object.assign({}, DEFAULT_CATEGORIES, options.categories || {});
  const activeRules = BUILTIN_RULES.filter((rule) => categories[rule.category] !== false);
  let customRuleErrors = [];

  if (options.proActive && Array.isArray(options.customRules) && options.customRules.length > 0) {
    const compiled = compileCustomRules(options.customRules);
    customRuleErrors = compiled.errors;
    for (const r of compiled.rules) {
      activeRules.push(r);
    }
  }

  const redactedRanges = findAlreadyRedactedRanges(source);
  const candidates = [];

  for (const rule of activeRules) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g');
    let match;
    while ((match = regex.exec(source)) !== null) {
      const value = match[0];
      if (!value) {
        regex.lastIndex++;
        continue;
      }
      const start = match.index;
      const end = start + value.length;

      if (overlapsAny(start, end, redactedRanges)) {
        continue;
      }
      if (typeof rule.validate === 'function' && !rule.validate(match, source)) {
        continue;
      }
      const extra = typeof rule.extra === 'function' ? rule.extra(match, source) : {};
      candidates.push({
        ruleId: rule.id,
        ruleName: rule.name,
        category: rule.category,
        severity: rule.severity,
        tagType: rule.tagType,
        priority: rule.priority,
        start,
        end,
        rawValue: value,
        maskedPreview: maskSecret(value, rule.id),
        ...extra
      });
    }
  }

  // Resolve overlapping spans: higher priority first, then longer span, then earlier start
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted = [];
  const occupied = [];
  for (const c of candidates) {
    if (!overlapsAny(c.start, c.end, occupied)) {
      accepted.push(c);
      occupied.push([c.start, c.end]);
    }
  }

  // Sort final findings in document order
  accepted.sort((a, b) => a.start - b.start);

  const lineStarts = buildLineIndex(source);
  const findings = accepted.map((item) => {
    const pos = offsetToLineCol(lineStarts, item.start);
    return {
      ruleId: item.ruleId,
      ruleName: item.ruleName,
      category: item.category,
      severity: item.severity,
      tagType: item.tagType,
      line: pos.line,
      column: pos.column,
      start: item.start,
      end: item.end,
      length: item.end - item.start,
      rawValue: item.rawValue,
      maskedPreview: item.maskedPreview,
      ...(item.ipScope ? { ipScope: item.ipScope } : {})
    };
  });

  return { findings, customRuleErrors };
}

/**
 * Format a deterministic placeholder tag using the user's format template.
 * Default: "[REDACTED:{TYPE}_{INDEX}]" -> "[REDACTED:OPENAI_KEY_1]"
 */
function formatRedactionTag(template, tagType, index, category) {
  const tpl = typeof template === 'string' && template.trim()
    ? template.trim()
    : DEFAULT_REDACTION_FORMAT;
  return tpl
    .replace(/\{TYPE\}/g, String(tagType || 'SECRET'))
    .replace(/\{INDEX\}/g, String(index))
    .replace(/\{CATEGORY\}/g, String(category || 'SECRET').toUpperCase());
}

/**
 * Produce a deterministically redacted copy of Markdown text.
 * Identical secret values of the same tagType receive the exact same placeholder index
 * so AI assistants retain referential context without seeing real secrets.
 *
 * @param {string} text
 * @param {{
 *   categories?: Record<string, boolean>,
 *   customRules?: Array<object>,
 *   proActive?: boolean,
 *   redactionFormat?: string
 * }} [options]
 * @returns {{
 *   redactedText: string,
 *   findings: Array<object>,
 *   replacements: Array<{ placeholder: string, ruleId: string, tagType: string, maskedPreview: string, count: number }>,
 *   customRuleErrors: Array<string>
 * }}
 */
function redactMarkdownText(text, options = {}) {
  const source = typeof text === 'string' ? text : '';
  const { findings, customRuleErrors } = scanMarkdownSecrets(source, options);
  if (findings.length === 0) {
    return {
      redactedText: source,
      findings: [],
      replacements: [],
      customRuleErrors
    };
  }

  const tagCounters = new Map();
  const valueToPlaceholder = new Map();
  const replacementMeta = new Map();

  const annotatedFindings = findings.map((f) => {
    const mapKey = `${f.tagType}::${f.rawValue}`;
    let placeholder = valueToPlaceholder.get(mapKey);
    if (!placeholder) {
      const nextIdx = (tagCounters.get(f.tagType) || 0) + 1;
      tagCounters.set(f.tagType, nextIdx);
      placeholder = formatRedactionTag(options.redactionFormat, f.tagType, nextIdx, f.category);
      valueToPlaceholder.set(mapKey, placeholder);
      replacementMeta.set(placeholder, {
        placeholder,
        ruleId: f.ruleId,
        tagType: f.tagType,
        maskedPreview: f.maskedPreview,
        count: 0
      });
    }
    const meta = replacementMeta.get(placeholder);
    meta.count += 1;
    return Object.assign({}, f, { placeholder });
  });

  // Apply replacements from left to right using exact character offsets
  let cursor = 0;
  const chunks = [];
  for (const f of annotatedFindings) {
    chunks.push(source.slice(cursor, f.start));
    chunks.push(f.placeholder);
    cursor = f.end;
  }
  chunks.push(source.slice(cursor));

  return {
    redactedText: chunks.join(''),
    findings: annotatedFindings,
    replacements: Array.from(replacementMeta.values()),
    customRuleErrors
  };
}

/**
 * Strip rawValue before persisting or exporting findings to reports/UI state.
 */
function sanitizeFindingForReport(finding, filePath) {
  return {
    file: filePath || finding.file || '',
    line: finding.line,
    column: finding.column,
    ruleId: finding.ruleId,
    ruleName: finding.ruleName,
    category: finding.category,
    severity: finding.severity,
    tagType: finding.tagType,
    maskedPreview: finding.maskedPreview,
    ...(finding.ipScope ? { ipScope: finding.ipScope } : {})
  };
}

module.exports = {
  CATEGORY_KEYS,
  DEFAULT_CATEGORIES,
  DEFAULT_REDACTION_FORMAT,
  BUILTIN_RULES,
  maskSecret,
  formatRedactionTag,
  compileCustomRules,
  scanMarkdownSecrets,
  redactMarkdownText,
  sanitizeFindingForReport
};
