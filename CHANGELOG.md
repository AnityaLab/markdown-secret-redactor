# Changelog

## 1.0.0 — 2026-12-30

### Added
- **Free Tier (100% Offline, Desktop + iOS + Android)**:
  - **Scan current note for plaintext secrets & PII**: Detects 14 concrete secret and PII patterns (OpenAI/Anthropic `sk-`, GitHub `ghp_`/`github_pat_`, AWS `AKIA`/`ASIA`, Stripe `sk_live_`/`sk_test_`, Slack `xoxb-`, Google `AIza`, HuggingFace `hf_`, JWT tokens, DB connection strings with passwords, Private Key PEM blocks, email addresses, CN/US phone numbers, and IPv4 private/public addresses) with line numbers and masked previews.
  - **Copy redacted note to clipboard (AI-safe)**: Generates deterministic placeholders such as `[REDACTED:OPENAI_KEY_1]` without modifying the underlying note.
  - **Redact secrets in current note in-place**: Confirmation modal before replacing detected secrets directly in the active editor.
  - **Settings Tab**: Individual category toggles (`API Keys`, `Private Keys`, `DB URLs`, `Emails`, `Phones`, `IPs`) and customizable redaction placeholder tag format.
- **Optional Pro Tier (Zero-Server Offline Ed25519 License)**:
  - **Audit entire vault & generate compliance report**: Scans all Markdown notes in the vault and writes both a clean Markdown compliance report and an Excel-safe UTF-8 BOM CSV export with masked previews and zero raw secret leakage.
  - **Custom Regex Rules**: Add custom pattern detectors directly in settings.
  - Pure Web Crypto API (`Ed25519`) verification with a pure-JS RFC 8032 fallback for mobile compatibility and zero network calls.
