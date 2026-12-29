# Detection Rules Portfolio

Curated detection engineering repository containing Sigma rules, SIEM queries (Splunk / Wazuh), tuning notes, and test fixtures developed for SOC operations and threat hunting.

## Highlights
- MITRE ATT&CK mapped rules with documented false positives and tuning guidance.
- Sanitized test fixtures for validating detection logic before deployment.
- Automated YAML/metadata validation via GitHub Actions.

## Repository Structure
- `rules/` — Detection rules organized by platform/format (`sigma/`, `splunk/`, `wazuh/`).
- `tests/` — Sample/sanitized log events and expected match notes.
- `docs/` — Architecture notes, tuning methodology, and naming conventions.
- `.github/workflows/` — Automated linting and schema checks.

## Rules Index
| Rule | Platform | MITRE ATT&CK | Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Suspicious PowerShell Parent Process | Sigma | T1059.001 | Draft/Lab | Needs parent allowlist tuning |
| Suspicious Linux Discovery Commands | Sigma | T1082 / T1083 | Draft/Lab | High FP risk on admin hosts |
| Allow Inbound Traffic in Firewall Rule | Splunk (ESCU-based) | T1562.004 | Lab | Scope to critical assets |

## Lab & Validation Notes
Rules are validated in an isolated lab environment prior to any production consideration. Review `docs/tuning-guide.md` for environment-specific exclusions.

## Disclaimer
All sample logs and configurations are sanitized for educational and portfolio purposes.
