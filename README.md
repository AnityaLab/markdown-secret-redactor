# Markdown Secret Redactor

Scan, mask, and redact plaintext API keys, tokens, database credentials, private keys, and PII **100% locally** before pasting notes into AI assistants (ChatGPT, Claude, Gemini) or publishing your notes.

- **100% Offline & Zero Telemetry**: Never sends your notes, secrets, or license checks to any external server.
- **Desktop + iOS + Android Compatible** (`isDesktopOnly: false`): Built strictly with standard JavaScript and Web Crypto API (with a pure-JS RFC 8032 Ed25519 fallback). Zero Node.js built-ins.
- **Author**: AnityaLab (Zhiyang Guo / 无常) · [https://anitya.fun](https://anitya.fun)
- **Repository**: [https://github.com/AnityaLab/markdown-secret-redactor](https://github.com/AnityaLab/markdown-secret-redactor)

---

## Free Tier Features (Included Out of the Box)

All core single-note protection features are completely free forever:

1. **Scan current note for plaintext secrets & PII**
   - Scans the active Markdown note across **15 built-in detectors**:
     - OpenAI API keys (`sk-`, `sk-proj-`, `sk-svcacct-`)
     - Anthropic API keys (`sk-ant-...`)
     - GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`)
     - AWS Access Key IDs (`AKIA...`, `ASIA...`)
     - Stripe secret & restricted keys (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`)
     - Slack bot & user tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`)
     - Google API keys (`AIza...`)
     - HuggingFace tokens (`hf_...`)
     - JSON Web Tokens (`eyJ...`)
     - Database connection strings with embedded passwords (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`, `mssql://`)
     - Private key PEM blocks (`-----BEGIN ... PRIVATE KEY-----`)
     - Email addresses (ignoring image/code filenames like `icon@2x.png`)
     - China mainland mobile phone numbers (`+86` / 11-digit)
     - US / North America phone numbers
     - IPv4 private and public addresses (ignoring version labels)
   - Opens a clean summary modal with line/column numbers, severity badges, and **masked previews** (never prints raw secret values in reports).
2. **Copy redacted note to clipboard (AI-safe)**
   - Replaces detected secrets and PII with **deterministic placeholders** such as `[REDACTED:OPENAI_KEY_1]`, `[REDACTED:GITHUB_TOKEN_1]`, and `[REDACTED:EMAIL_1]`.
   - Identical secret values reuse the same placeholder index so AI assistants preserve referential context without ever seeing real credentials.
   - Leaves your original Markdown note completely untouched.
3. **Redact secrets in current note in-place**
   - Shows a confirmation modal listing every masked match and its target placeholder before modifying the active editor buffer (undoable via `Ctrl/Cmd+Z`).
4. **Configurable Settings**
   - Toggle individual detector categories (`API Keys`, `Private Keys`, `DB URLs`, `Emails`, `Phones`, `IPs`).
   - Customize the placeholder tag format using `{TYPE}`, `{INDEX}`, and `{CATEGORY}`.

---

## Optional Pro Tier (Zero-Server Offline Ed25519 License)

To support ongoing development while keeping the plugin **100% offline**, an optional Pro tier unlocks power-user compliance workflows:

- **Audit entire vault & generate compliance report**: Scans every Markdown note in your vault and writes:
  - A clean **Markdown compliance report** (`secret-audit-report-<timestamp>.md`) with severity/category breakdowns and masked previews.
  - An **Excel-safe UTF-8 BOM CSV export** (`secret-audit-report-<timestamp>.csv`) with RFC 4180 escaping and spreadsheet formula-injection neutralization.
  - Zero plaintext secrets ever leak into generated reports.
- **Custom regex rules**: Define your own organization-specific secret or internal ID patterns directly in settings.

### Transparent Pricing & Zero-Server Verification
- **Global / 0-fee USDC Checkout**: [https://anityalab.github.io/anitya-tools/pro.html](https://anityalab.github.io/anitya-tools/pro.html)
- **China / RMB Checkout**: [https://mbd.pub/o/anityalab](https://mbd.pub/o/anityalab)
- License keys (`MSRPRO1.<payload>.<signature>`) are signed offline with Ed25519 and verified locally on your device using Web Crypto API (`crypto.subtle.verify`) with a pure-JS RFC 8032 fallback. **No license server, no phone-home, no tracking.**

---

## Security & Privacy Disclosure

- **Zero network requests**: This plugin makes zero `fetch`, `XMLHttpRequest`, `WebSocket`, or external API calls.
- **Zero telemetry or analytics**: Nothing leaves your vault.
- **Mobile safe**: Uses only standard JavaScript, Web Crypto API, and the official Vault/Editor API (`isDesktopOnly: false`).

---

## Development & Local Build

```bash
cd plugin
npm run build
npm test
```

## License

MIT License — Copyright (c) 2026 AnityaLab (Zhiyang Guo / 无常).
