# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Ensemble AI, please report it privately through **GitHub Security Advisories**:

- [Open a private security advisory](https://github.com/VampFay/ensemble-ai-devsecops/security/advisories/new)

Please do **not** open public GitHub issues for undisclosed vulnerabilities. Include steps to reproduce, affected components, and potential impact so the issue can be triaged and patched promptly.

## Intentionally Vulnerable Targets (`mock_app/`)

The `mock_app/` directory contains **intentionally vulnerable sample applications** (PHP object injection, Python SSRF, and Node.js BOLA/IDOR) used exclusively for isolated testing, SAST verification, and deterministic replay demos.

- **Never** deploy `mock_app/` in a production environment or expose it to untrusted networks.
- Automated Semgrep findings inside `mock_app/` are expected and part of the verification suite.

## Security Controls & Runtime Boundaries

- **Encryption at rest:** Set `ENSEMBLE_ENCRYPTION_KEY` (32-byte URL-safe base64 Fernet key) in production. `ensemble_ai/crypto.py` fails closed on encryption errors and redacts key-mismatch ciphertext on reads.
- **API & WebSocket authentication:** Set `ENSEMBLE_ADMIN_API_KEY` to enforce constant-time `X-API-Key` validation on admin REST routes (`/api/vulns`, `/api/audit_log`, `/approve`, `/reject`, `/api/trigger`) and `?api_key=` validation on `/ws`.
- **Exploit execution boundary:** `ensemble_ai/tools.py` isolates exploit subprocesses using `resource.setrlimit` and a minimal `PATH`-only environment for local demonstrations; see [RUNBOOK.md](RUNBOOK.md) for full container-level isolation guidance in production.
