'use strict';

/**
 * Markdown Secret Redactor — Obsidian Community Plugin Entrypoint
 * 100% Offline, Mobile-Compatible (isDesktopOnly: false), Zero Telemetry, Zero Node Built-ins.
 *
 * Brand: AnityaLab (Zhiyang Guo / 无常) | https://anitya.fun
 * Repo: https://github.com/AnityaLab/markdown-secret-redactor
 */

const {
  Plugin,
  PluginSettingTab,
  Setting,
  Modal,
  Notice,
  MarkdownView
} = require('obsidian');

const {
  DEFAULT_CATEGORIES,
  DEFAULT_REDACTION_FORMAT,
  formatRedactionTag,
  scanMarkdownSecrets,
  redactMarkdownText
} = require('./detectors');

const { verifyLicenseToken } = require('./licenseVerifier');
const { auditVaultNotes, exportMarkdownReport, exportCsvReport } = require('./reportExporter');

const PRO_CHECKOUT_USDC_URL = 'https://anityalab.github.io/anitya-tools/pro.html';
const PRO_CHECKOUT_RMB_URL = 'https://mbd.pub/o/anityalab';
const REPORT_PREFIX = 'secret-audit-report-';

const DEFAULT_SETTINGS = {
  categories: Object.assign({}, DEFAULT_CATEGORIES),
  redactionFormat: DEFAULT_REDACTION_FORMAT,
  licenseKey: '',
  customRules: [],
  auditOutputFolder: ''
};

function normalizeSettings(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  return {
    categories: Object.assign({}, DEFAULT_CATEGORIES, src.categories || {}),
    redactionFormat:
      typeof src.redactionFormat === 'string' && src.redactionFormat.trim()
        ? src.redactionFormat.trim()
        : DEFAULT_REDACTION_FORMAT,
    licenseKey: typeof src.licenseKey === 'string' ? src.licenseKey.trim() : '',
    customRules: Array.isArray(src.customRules) ? src.customRules : [],
    auditOutputFolder:
      typeof src.auditOutputFolder === 'string'
        ? src.auditOutputFolder.trim().replace(/^\/+|\/+$/g, '')
        : ''
  };
}

function buildTimestampSlug(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `-${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`
  );
}

async function copyTextToClipboard(text) {
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    await navigator.clipboard.writeText(text);
    return true;
  }
  return false;
}

class ScanSummaryModal extends Modal {
  constructor(app, plugin, context) {
    super(app);
    this.plugin = plugin;
    this.context = context;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass('msr-modal');

    const { noteTitle, findings, customRuleErrors, canRedactInPlace } = this.context;

    contentEl.createEl('h2', { text: 'Secret & PII scan results' });
    contentEl.createEl('p', {
      cls: 'msr-subtitle',
      text: `Note: ${noteTitle}`
    });

    if (Array.isArray(customRuleErrors) && customRuleErrors.length > 0) {
      const warnBox = contentEl.createDiv({ cls: 'msr-warning-box' });
      warnBox.createEl('strong', { text: 'Custom rule warnings:' });
      for (const msg of customRuleErrors) {
        warnBox.createEl('div', { text: msg });
      }
    }

    if (findings.length === 0) {
      const okBox = contentEl.createDiv({ cls: 'msr-clean-box' });
      okBox.createEl('p', {
        text: 'No plaintext secrets or PII detected with the currently enabled categories.'
      });
      const footer = contentEl.createDiv({ cls: 'msr-modal-actions' });
      const closeBtn = footer.createEl('button', { text: 'Close', cls: 'mod-cta' });
      closeBtn.addEventListener('click', () => this.close());
      return;
    }

    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (counts[f.severity] !== undefined) counts[f.severity] += 1;
    }

    const statsBar = contentEl.createDiv({ cls: 'msr-stats-bar' });
    statsBar.createEl('span', { cls: 'msr-badge msr-badge-total', text: `Total: ${findings.length}` });
    if (counts.critical > 0) {
      statsBar.createEl('span', { cls: 'msr-badge msr-sev-critical', text: `Critical: ${counts.critical}` });
    }
    if (counts.high > 0) {
      statsBar.createEl('span', { cls: 'msr-badge msr-sev-high', text: `High: ${counts.high}` });
    }
    if (counts.medium > 0) {
      statsBar.createEl('span', { cls: 'msr-badge msr-sev-medium', text: `Medium: ${counts.medium}` });
    }
    if (counts.low > 0) {
      statsBar.createEl('span', { cls: 'msr-badge msr-sev-low', text: `Low: ${counts.low}` });
    }

    const tableWrap = contentEl.createDiv({ cls: 'msr-table-wrap' });
    const table = tableWrap.createEl('table', { cls: 'msr-table' });
    const thead = table.createEl('thead');
    const headRow = thead.createEl('tr');
    headRow.createEl('th', { text: 'Line' });
    headRow.createEl('th', { text: 'Severity' });
    headRow.createEl('th', { text: 'Detector' });
    headRow.createEl('th', { text: 'Masked preview' });

    const tbody = table.createEl('tbody');
    for (const f of findings) {
      const tr = tbody.createEl('tr');
      tr.createEl('td', { text: `L${f.line}:${f.column}` });
      const sevCell = tr.createEl('td');
      sevCell.createEl('span', {
        cls: `msr-badge msr-sev-${f.severity}`,
        text: String(f.severity || 'medium').toUpperCase()
      });
      tr.createEl('td', { text: f.ruleName });
      const prevCell = tr.createEl('td');
      prevCell.createEl('code', { text: f.maskedPreview });
    }

    const actions = contentEl.createDiv({ cls: 'msr-modal-actions' });

    const copyBtn = actions.createEl('button', {
      text: 'Copy redacted note (AI-safe)',
      cls: 'mod-cta'
    });
    copyBtn.addEventListener('click', () => {
      this.close();
      this.plugin.copyRedactedActiveNote();
    });

    if (canRedactInPlace) {
      const redactBtn = actions.createEl('button', {
        text: 'Redact in-place...',
        cls: 'mod-warning'
      });
      redactBtn.addEventListener('click', () => {
        this.close();
        this.plugin.promptRedactActiveNoteInPlace();
      });
    }

    const closeBtn = actions.createEl('button', { text: 'Close' });
    closeBtn.addEventListener('click', () => this.close());
  }

  onClose() {
    this.contentEl.empty();
  }
}

class ConfirmRedactModal extends Modal {
  constructor(app, options) {
    super(app);
    this.noteTitle = options.noteTitle;
    this.replacements = options.replacements;
    this.totalMatches = options.totalMatches;
    this.onConfirm = options.onConfirm;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass('msr-modal');

    contentEl.createEl('h2', { text: 'Confirm in-place redaction' });
    contentEl.createEl('p', {
      text: `Replace ${this.totalMatches} detected secret/PII match(es) across ${this.replacements.length} unique value(s) in "${this.noteTitle}"?`
    });
    contentEl.createEl('p', {
      cls: 'msr-subtitle',
      text: 'This modifies the active editor buffer. You can undo with Ctrl/Cmd+Z.'
    });

    const list = contentEl.createEl('ul', { cls: 'msr-confirm-list' });
    for (const item of this.replacements) {
      const li = list.createEl('li');
      li.createEl('code', { text: item.maskedPreview });
      li.createEl('span', { text: ' -> ' });
      li.createEl('code', { text: item.placeholder });
      if (item.count > 1) {
        li.createEl('span', { text: ` (${item.count}x)` });
      }
    }

    const actions = contentEl.createDiv({ cls: 'msr-modal-actions' });
    const confirmBtn = actions.createEl('button', {
      text: 'Redact in-place',
      cls: 'mod-warning'
    });
    confirmBtn.addEventListener('click', () => {
      this.close();
      if (typeof this.onConfirm === 'function') {
        this.onConfirm();
      }
    });

    const cancelBtn = actions.createEl('button', { text: 'Cancel' });
    cancelBtn.addEventListener('click', () => this.close());
  }

  onClose() {
    this.contentEl.empty();
  }
}

class ProUpgradeModal extends Modal {
  constructor(app, reason) {
    super(app);
    this.reason = reason || '';
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass('msr-modal');

    contentEl.createEl('h2', { text: 'Markdown Secret Redactor Pro (offline)' });
    contentEl.createEl('p', {
      text: 'Single-note scanning, AI-safe redacted clipboard copy, and in-place redaction are free forever. Vault-wide compliance audits (Markdown + Excel-safe UTF-8 BOM CSV) and custom regex rules require an offline Pro license key.'
    });

    if (this.reason) {
      contentEl.createEl('p', {
        cls: 'msr-subtitle',
        text: `Current status: ${this.reason}`
      });
    }

    const linksBox = contentEl.createDiv({ cls: 'msr-pro-links' });
    const p1 = linksBox.createEl('p');
    p1.createEl('span', { text: 'Global / 0-fee USDC checkout: ' });
    p1.createEl('a', {
      text: PRO_CHECKOUT_USDC_URL,
      href: PRO_CHECKOUT_USDC_URL
    });

    const p2 = linksBox.createEl('p');
    p2.createEl('span', { text: 'China / RMB checkout: ' });
    p2.createEl('a', {
      text: PRO_CHECKOUT_RMB_URL,
      href: PRO_CHECKOUT_RMB_URL
    });

    contentEl.createEl('p', {
      cls: 'msr-subtitle',
      text: 'License keys are Ed25519-signed and verified 100% offline on your device with zero server calls.'
    });

    const actions = contentEl.createDiv({ cls: 'msr-modal-actions' });
    const closeBtn = actions.createEl('button', { text: 'Close', cls: 'mod-cta' });
    closeBtn.addEventListener('click', () => this.close());
  }

  onClose() {
    this.contentEl.empty();
  }
}

class VaultAuditModal extends Modal {
  constructor(app, result) {
    super(app);
    this.result = result;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass('msr-modal');

    const { notesScanned, notesWithFindings, totalFindings, mdPath, csvPath } = this.result;

    contentEl.createEl('h2', { text: 'Vault compliance audit complete' });
    contentEl.createEl('p', {
      text: `Scanned ${notesScanned} Markdown note(s). Found ${totalFindings} masked finding(s) across ${notesWithFindings} note(s).`
    });

    const filesBox = contentEl.createDiv({ cls: 'msr-clean-box' });
    filesBox.createEl('div', { text: `Markdown report: ${mdPath}` });
    filesBox.createEl('div', { text: `Excel-safe UTF-8 BOM CSV: ${csvPath}` });

    contentEl.createEl('p', {
      cls: 'msr-subtitle',
      text: 'Zero plaintext secrets were written into either report file.'
    });

    const actions = contentEl.createDiv({ cls: 'msr-modal-actions' });
    const openBtn = actions.createEl('button', {
      text: 'Open Markdown report',
      cls: 'mod-cta'
    });
    openBtn.addEventListener('click', async () => {
      this.close();
      if (this.app.workspace && typeof this.app.workspace.openLinkText === 'function') {
        await this.app.workspace.openLinkText(mdPath, '', false);
      }
    });

    const closeBtn = actions.createEl('button', { text: 'Close' });
    closeBtn.addEventListener('click', () => this.close());
  }

  onClose() {
    this.contentEl.empty();
  }
}

class MarkdownSecretRedactorSettingTab extends PluginSettingTab {
  constructor(app, plugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  display() {
    const { containerEl } = this;
    containerEl.empty();

    new Setting(containerEl)
      .setName('Detector categories')
      .setHeading();

    const categoryItems = [
      ['apiKeys', 'API keys & tokens', 'OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, HuggingFace, and JWT tokens.'],
      ['privateKeys', 'Private key PEM blocks', 'RSA, EC, OpenSSH, PGP, and generic PEM private key blocks.'],
      ['dbUrls', 'Database connection strings', 'PostgreSQL, MySQL, MongoDB, Redis, AMQP, and SQL Server URLs containing passwords.'],
      ['emails', 'Email addresses', 'Standard personal and work email addresses.'],
      ['phones', 'Phone numbers', 'China mainland (+86) and US/North America (+1) phone numbers.'],
      ['ips', 'IPv4 addresses', 'Private LAN and public routable IPv4 addresses.']
    ];

    for (const [key, label, desc] of categoryItems) {
      new Setting(containerEl)
        .setName(label)
        .setDesc(desc)
        .addToggle((toggle) => {
          toggle
            .setValue(this.plugin.settings.categories[key] !== false)
            .onChange(async (value) => {
              this.plugin.settings.categories[key] = value;
              await this.plugin.saveSettings();
            });
        });
    }

    new Setting(containerEl)
      .setName('Redaction format')
      .setHeading();

    const previewExample = formatRedactionTag(
      this.plugin.settings.redactionFormat,
      'OPENAI_KEY',
      1,
      'apiKeys'
    );

    new Setting(containerEl)
      .setName('Placeholder tag format')
      .setDesc(`Supported tokens: {TYPE}, {INDEX}, {CATEGORY}. Preview: ${previewExample}`)
      .addText((text) => {
        text
          .setPlaceholder(DEFAULT_REDACTION_FORMAT)
          .setValue(this.plugin.settings.redactionFormat)
          .onChange(async (value) => {
            this.plugin.settings.redactionFormat = value.trim() || DEFAULT_REDACTION_FORMAT;
            await this.plugin.saveSettings();
          });
      });

    new Setting(containerEl)
      .setName('Pro license (100% offline)')
      .setHeading();

    const statusText = this.plugin.proStatus.valid
      ? `Active (${String(this.plugin.proStatus.payload.plan || 'pro').toUpperCase()}) for ${this.plugin.proStatus.payload.sub || 'licensed user'} — verified offline via ${this.plugin.proStatus.engine || 'Ed25519'}.`
      : 'Free tier active. Pro unlocks vault-wide compliance audit reports (Markdown + Excel-safe UTF-8 BOM CSV) and custom regex rules.';

    const licenseSetting = new Setting(containerEl)
      .setName('Offline Ed25519 license key')
      .setDesc(statusText)
      .addText((text) => {
        text
          .setPlaceholder('MSRPRO1....')
          .setValue(this.plugin.settings.licenseKey)
          .onChange((value) => {
            this.plugin.settings.licenseKey = value.trim();
          });
      })
      .addButton((btn) => {
        btn
          .setButtonText('Verify & save')
          .setCta()
          .onClick(async () => {
            const res = await this.plugin.refreshProStatus();
            await this.plugin.saveSettings();
            if (res.valid) {
              new Notice(`Pro license activated (${String(res.payload.plan || 'pro').toUpperCase()}).`);
            } else if (!this.plugin.settings.licenseKey) {
              new Notice('License key cleared. Running on Free tier.');
            } else {
              new Notice(`License verification failed: ${res.reason}`);
            }
            this.display();
          });
      });

    const proInfo = containerEl.createDiv({ cls: 'msr-pro-links' });
    const pUsdc = proInfo.createEl('p');
    pUsdc.createEl('span', { text: 'Get Pro (0-fee USDC): ' });
    pUsdc.createEl('a', { text: PRO_CHECKOUT_USDC_URL, href: PRO_CHECKOUT_USDC_URL });
    const pRmb = proInfo.createEl('p');
    pRmb.createEl('span', { text: 'Get Pro (RMB): ' });
    pRmb.createEl('a', { text: PRO_CHECKOUT_RMB_URL, href: PRO_CHECKOUT_RMB_URL });

    // Suppress unused variable lint if strict
    void licenseSetting;

    new Setting(containerEl)
      .setName('Pro: vault audit & custom regex rules')
      .setHeading();

    new Setting(containerEl)
      .setName('Audit report output folder')
      .setDesc('Optional vault-relative folder for generated Markdown and CSV audit reports (leave blank for vault root).')
      .addText((text) => {
        text
          .setPlaceholder('security-audits')
          .setValue(this.plugin.settings.auditOutputFolder)
          .onChange(async (value) => {
            this.plugin.settings.auditOutputFolder = value.trim().replace(/^\/+|\/+$/g, '');
            await this.plugin.saveSettings();
          });
      });

    if (!this.plugin.proStatus.valid) {
      containerEl.createEl('p', {
        cls: 'msr-subtitle',
        text: 'Activate an offline Pro license key above to enable custom regex rules.'
      });
      return;
    }

    const rules = this.plugin.settings.customRules;
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      new Setting(containerEl)
        .setName(`${rule.name || `Rule ${i + 1}`} [${rule.tagType || 'CUSTOM'}]`)
        .setDesc(`Pattern: /${rule.pattern}/${rule.flags || 'g'} (${rule.severity || 'high'})`)
        .addButton((btn) => {
          btn
            .setButtonText('Remove')
            .setWarning()
            .onClick(async () => {
              this.plugin.settings.customRules.splice(i, 1);
              await this.plugin.saveSettings();
              this.display();
            });
        });
    }

    let draftName = '';
    let draftPattern = '';
    let draftTag = '';

    new Setting(containerEl)
      .setName('Add custom regex rule')
      .setDesc('Matches are masked in scan modals and reports, and redacted using [REDACTED:<TAG>_<INDEX>].')
      .addText((text) => {
        text.setPlaceholder('Rule name (e.g. Internal Token)').onChange((v) => {
          draftName = v.trim();
        });
      })
      .addText((text) => {
        text.setPlaceholder('Regex (e.g. CORP-[A-Z0-9]{12})').onChange((v) => {
          draftPattern = v.trim();
        });
      })
      .addText((text) => {
        text.setPlaceholder('Tag (e.g. CORP_TOKEN)').onChange((v) => {
          draftTag = v.trim();
        });
      })
      .addButton((btn) => {
        btn
          .setButtonText('Add rule')
          .setCta()
          .onClick(async () => {
            if (!draftPattern) {
              new Notice('Enter a valid regular expression pattern.');
              return;
            }
            try {
              const testRe = new RegExp(draftPattern, 'g');
              if (testRe.test('')) {
                new Notice('Pattern rejected because it matches an empty string.');
                return;
              }
            } catch (err) {
              new Notice(`Invalid regex: ${err && err.message ? err.message : 'syntax error'}`);
              return;
            }
            this.plugin.settings.customRules.push({
              name: draftName || 'Custom Secret',
              pattern: draftPattern,
              flags: 'g',
              tagType: (draftTag || draftName || 'CUSTOM').toUpperCase().replace(/[^A-Z0-9]+/g, '_'),
              severity: 'high'
            });
            await this.plugin.saveSettings();
            new Notice('Custom regex rule added.');
            this.display();
          });
      });
  }
}

class MarkdownSecretRedactorPlugin extends Plugin {
  async onload() {
    this.settings = normalizeSettings(await this.loadData());
    this.proStatus = { valid: false, reason: 'NO_LICENSE' };
    await this.refreshProStatus();

    this.addRibbonIcon('shield-check', 'Scan current note for secrets & PII', () => {
      this.scanActiveNote();
    });

    this.addCommand({
      id: 'scan-current-note',
      name: 'Scan current note for plaintext secrets & PII',
      callback: () => {
        this.scanActiveNote();
      }
    });

    this.addCommand({
      id: 'copy-redacted-note',
      name: 'Copy redacted note to clipboard (AI-safe)',
      callback: () => {
        this.copyRedactedActiveNote();
      }
    });

    this.addCommand({
      id: 'redact-current-note-inplace',
      name: 'Redact secrets in current note in-place',
      callback: () => {
        this.promptRedactActiveNoteInPlace();
      }
    });

    this.addCommand({
      id: 'audit-entire-vault',
      name: 'Audit entire vault & generate compliance report',
      callback: () => {
        this.auditEntireVault();
      }
    });

    this.registerEvent(
      this.app.workspace.on('editor-menu', (menu) => {
        menu.addItem((item) => {
          item
            .setTitle('Scan note for plaintext secrets & PII')
            .setIcon('shield-check')
            .onClick(() => {
              this.scanActiveNote();
            });
        });
        menu.addItem((item) => {
          item
            .setTitle('Copy redacted note to clipboard (AI-safe)')
            .setIcon('copy')
            .onClick(() => {
              this.copyRedactedActiveNote();
            });
        });
      })
    );

    this.registerEvent(
      this.app.workspace.on('file-menu', (menu, file) => {
        if (file && file.extension === 'md') {
          menu.addItem((item) => {
            item
              .setTitle('Scan note for plaintext secrets & PII')
              .setIcon('shield-check')
              .onClick(async () => {
                const content = await this.app.vault.read(file);
                const result = scanMarkdownSecrets(content, this.getScanOptions());
                const modal = new ScanSummaryModal(this.app, this, {
                  noteTitle: file.path,
                  findings: result.findings,
                  customRuleErrors: result.customRuleErrors,
                  canRedactInPlace: false
                });
                modal.open();
              });
          });
        }
      })
    );

    this.addSettingTab(new MarkdownSecretRedactorSettingTab(this.app, this));
  }

  onunload() {
    // All events, commands, and ribbon items are automatically released by Plugin lifecycle.
  }

  async saveSettings() {
    await this.saveData(this.settings);
  }

  async refreshProStatus() {
    if (!this.settings.licenseKey) {
      this.proStatus = { valid: false, reason: 'NO_LICENSE' };
      return this.proStatus;
    }
    this.proStatus = await verifyLicenseToken(this.settings.licenseKey);
    return this.proStatus;
  }

  getScanOptions() {
    return {
      categories: this.settings.categories,
      customRules: this.settings.customRules,
      proActive: Boolean(this.proStatus && this.proStatus.valid),
      redactionFormat: this.settings.redactionFormat
    };
  }

  async getActiveNoteContext() {
    const view = this.app.workspace.getActiveViewOfType(MarkdownView);
    if (!view) {
      new Notice('Open a Markdown note first.');
      return null;
    }
    const noteTitle = view.file ? view.file.path : 'Active note';
    if (view.editor && typeof view.editor.getValue === 'function') {
      return {
        view,
        editor: view.editor,
        noteTitle,
        content: view.editor.getValue()
      };
    }
    if (view.file) {
      const content = await this.app.vault.read(view.file);
      return {
        view,
        editor: null,
        noteTitle,
        content
      };
    }
    new Notice('Unable to read the active note.');
    return null;
  }

  async scanActiveNote() {
    const ctx = await this.getActiveNoteContext();
    if (!ctx) return null;

    const result = scanMarkdownSecrets(ctx.content, this.getScanOptions());
    const modal = new ScanSummaryModal(this.app, this, {
      noteTitle: ctx.noteTitle,
      findings: result.findings,
      customRuleErrors: result.customRuleErrors,
      canRedactInPlace: Boolean(ctx.editor)
    });
    modal.open();
    return result;
  }

  async copyRedactedActiveNote() {
    const ctx = await this.getActiveNoteContext();
    if (!ctx) return null;

    const result = redactMarkdownText(ctx.content, this.getScanOptions());
    const copied = await copyTextToClipboard(result.redactedText);
    if (!copied) {
      new Notice('Clipboard API unavailable in this environment.');
      return result;
    }

    if (result.findings.length === 0) {
      new Notice('Copied note to clipboard (0 secrets detected).');
    } else {
      new Notice(
        `Copied AI-safe redacted note to clipboard (${result.findings.length} match(es) replaced across ${result.replacements.length} unique secret(s); original note unchanged).`
      );
    }
    return result;
  }

  async promptRedactActiveNoteInPlace() {
    const ctx = await this.getActiveNoteContext();
    if (!ctx) return null;

    if (!ctx.editor || typeof ctx.editor.setValue !== 'function') {
      new Notice('Switch to Editing view to redact the current note in-place.');
      return null;
    }

    const result = redactMarkdownText(ctx.content, this.getScanOptions());
    if (result.findings.length === 0) {
      new Notice('No plaintext secrets or PII found in the current note.');
      return result;
    }

    const modal = new ConfirmRedactModal(this.app, {
      noteTitle: ctx.noteTitle,
      replacements: result.replacements,
      totalMatches: result.findings.length,
      onConfirm: () => {
        ctx.editor.setValue(result.redactedText);
        new Notice(
          `Redacted ${result.findings.length} secret/PII match(es) in-place.`
        );
      }
    });
    modal.open();
    return result;
  }

  async ensureFolderExists(folderPath) {
    if (!folderPath) return;
    const segments = folderPath.split('/').filter(Boolean);
    let current = '';
    for (const seg of segments) {
      current = current ? `${current}/${seg}` : seg;
      const existing = this.app.vault.getAbstractFileByPath(current);
      if (!existing) {
        await this.app.vault.createFolder(current);
      }
    }
  }

  async auditEntireVault() {
    const status = await this.refreshProStatus();
    if (!status.valid) {
      const modal = new ProUpgradeModal(this.app, status.reason);
      modal.open();
      return { blocked: true, reason: status.reason };
    }

    const mdFiles = this.app.vault.getMarkdownFiles();
    const notes = [];
    for (const file of mdFiles) {
      const baseName = file.name || file.path.split('/').pop() || '';
      if (baseName.startsWith(REPORT_PREFIX)) {
        continue;
      }
      const content = await this.app.vault.read(file);
      notes.push({ path: file.path, content });
    }

    const audit = auditVaultNotes(notes, this.getScanOptions());
    const scannedAt = new Date().toISOString();
    const vaultName = typeof this.app.vault.getName === 'function' ? this.app.vault.getName() : 'Vault';
    const planLabel = String((status.payload && status.payload.plan) || 'pro').toUpperCase();

    const mdReport = exportMarkdownReport({
      vaultName,
      scannedAt,
      notesScanned: audit.notesScanned,
      notesWithFindings: audit.notesWithFindings,
      findings: audit.findings,
      licensePlan: planLabel
    });
    const csvReport = exportCsvReport(audit.findings);

    const slug = buildTimestampSlug();
    const folder = this.settings.auditOutputFolder;
    if (folder) {
      await this.ensureFolderExists(folder);
    }
    const prefix = folder ? `${folder}/` : '';
    const mdPath = `${prefix}${REPORT_PREFIX}${slug}.md`;
    const csvPath = `${prefix}${REPORT_PREFIX}${slug}.csv`;

    await this.app.vault.create(mdPath, mdReport);
    await this.app.vault.create(csvPath, csvReport);

    const summary = {
      notesScanned: audit.notesScanned,
      notesWithFindings: audit.notesWithFindings,
      totalFindings: audit.findings.length,
      mdPath,
      csvPath,
      mdReport,
      csvReport
    };

    const modal = new VaultAuditModal(this.app, summary);
    modal.open();
    new Notice(`Vault audit complete: ${audit.findings.length} masked finding(s) written to ${mdPath} & ${csvPath}.`);
    return summary;
  }
}

module.exports = MarkdownSecretRedactorPlugin;
module.exports.default = MarkdownSecretRedactorPlugin;
module.exports.MarkdownSecretRedactorPlugin = MarkdownSecretRedactorPlugin;
module.exports.MarkdownSecretRedactorSettingTab = MarkdownSecretRedactorSettingTab;
module.exports.ScanSummaryModal = ScanSummaryModal;
module.exports.ConfirmRedactModal = ConfirmRedactModal;
module.exports.ProUpgradeModal = ProUpgradeModal;
module.exports.VaultAuditModal = VaultAuditModal;
module.exports.DEFAULT_SETTINGS = DEFAULT_SETTINGS;
