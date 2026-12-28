# DriftGuard — Secret Scanner & Config Drift Detector for VS Code

Find leaked secrets in your workspace and detect configuration drift
between `.env` files — entirely on your machine.

## Features

- **Scan Current File** — detects AWS keys, GitHub tokens, Slack tokens,
  private keys, JWTs, credentialed connection strings and secret-like assignments,
  with redacted previews (full secrets are never shown in reports)
- **Scan Workspace** — the same scan across your project files
- Diagnostics appear in the Problems panel, including automatically on save
- **Compare Two .env Files (Pro)** — keys only in one file, and keys whose
  values differ (values themselves stay hidden)
- **Baselines (Pro)** — snapshot a known-good `.env` (SHA-256 hashes only,
  never raw values) and diff later changes against it

## Free vs Pro

| Feature | Free | Pro |
|---|:---:|:---:|
| Scan current file / workspace | ✓ | ✓ |
| On-save diagnostics | ✓ | ✓ |
| Compare two .env files (drift report) | — | ✓ |
| Baselines & change detection | — | ✓ |

Pro is a one-time purchase licence sold through Gumroad:
<https://tabulane.gumroad.com/l/driftguard-pro>. Buy the licence there,
then run **DriftGuard: Activate License Key** and paste the key from your receipt.
The Marketplace listing itself never asks for your legal name or address.

## Commands

- `DriftGuard: Scan Current File for Secrets`
- `DriftGuard: Scan Workspace for Secrets`
- `DriftGuard: Compare Two .env Files (Pro)`
- `DriftGuard: Create Baseline from .env (Pro)`
- `DriftGuard: Compare Against Baseline (Pro)`
- `DriftGuard: Activate License Key`
- `DriftGuard: Show License Status`

## Privacy

- Scanning is 100% local. Scanned file contents never leave your machine,
  and reports only ever show masked previews of detected secrets.
- Baselines store SHA-256 hashes of values, not the values themselves.
- The only network request is license verification against Gumroad.
- The license key is stored in VS Code **SecretStorage**.
- Gumroad is the merchant of record; buyers see only the store/profile name
  and a support email.

## License & Terms

The source code in this repository is MIT licensed (see `LICENSE`).

Pro features are commercial software licensed to the purchaser through Gumroad:
one license key per purchaser (or per seat, where seat purchase is enabled),
for use on your own machines. Redistributing the packaged extension (.vsix),
sharing or reselling license keys, and removing copyright notices are not
permitted. Gumroad can revoke keys for purchases that are refunded or charged back.

## More from Tabulane

- [DataConvert](https://marketplace.visualstudio.com/items?itemName=tabulane.dataconvert) — Convert JSON, CSV, TSV and YAML locally.
- [MdTable](https://marketplace.visualstudio.com/items?itemName=tabulane.mdtable) — Format and convert Markdown tables.
- [EnvManager](https://marketplace.visualstudio.com/items?itemName=tabulane.envmanager-pro) — Mask and validate .env files.
- [RegexLab](https://marketplace.visualstudio.com/items?itemName=tabulane.regexlab) — Test regex, highlight matches and generate code.
- [CronExplain](https://marketplace.visualstudio.com/items?itemName=tabulane.cronexplain) — Explain cron expressions and preview next runs.
- [PortDeck](https://marketplace.visualstudio.com/items?itemName=tabulane.portdeck) — See listening ports and free busy ports.
- [ReleaseNote](https://marketplace.visualstudio.com/items?itemName=tabulane.releasenote) — Generate release notes from git history.
- [AiCommitMate](https://marketplace.visualstudio.com/items?itemName=tabulane.aicommitmate) — Generate commit messages from your staged diff (BYOK AI).
- [ApiDeck](https://marketplace.visualstudio.com/items?itemName=tabulane.apideck-runner) — Run .http requests and inspect API responses.
- [LogLens](https://marketplace.visualstudio.com/items?itemName=tabulane.loglens-plus) — Filter, summarize and export log files.
- [TeamConfigSync](https://marketplace.visualstudio.com/items?itemName=tabulane.teamconfigsync) — Share and compare VS Code settings with your team.
- [UpdateRadar](https://marketplace.visualstudio.com/items?itemName=tabulane.updateradar) — Check npm dependencies against the registry.

All run locally, with optional Pro licenses via Gumroad.
