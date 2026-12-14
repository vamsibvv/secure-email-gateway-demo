# Security Policy

## Demo only — no PHI

This repository is a **demo**. It uses fake data only, sends no email, and is
**not HIPAA certified** and not a HIPAA-compliant product.

- Do not enter patient information or any real protected health information (PHI)
  into the demo, issues, pull requests, screenshots, or logs.
- Do not use this code with real PHI. A production deployment handling ePHI needs,
  at minimum, a signed Business Associate Agreement (BAA), a documented risk
  analysis, production hardening, and appropriate certification/audit processes.

## No secrets in this repo — ever

- **No encryption keys, tokens, passwords, or credentials are hardcoded in this
  repo, and none may be added.** Demo message keys are generated ephemerally in
  the browser per message with WebCrypto and kept only in memory.
- Do not commit `.env` files with real values, private keys, API keys, database
  credentials, or real audit logs. `.gitignore` blocks common secret files, but
  it is a safety net, not a substitute for care.
- Production key management: AWS KMS envelope encryption (per-message data keys
  wrapped by KMS/HSM-backed keys), private keys in vault/HSM-backed storage, and
  secrets in AWS Secrets Manager or an equivalent vault, injected at runtime,
  rotated, and access-logged. Keys and secrets never live in code or GitHub.

If you find a secret in this repo or its history, treat it as compromised:
rotate/revoke it first, then report it privately to the maintainer. Do not open
a public issue containing the secret value.

## Reporting a vulnerability

Please report security issues privately to the repository maintainer (for example
via GitHub's private vulnerability reporting if enabled on the published repo),
rather than opening a public issue with exploit details or any real data.
Include: what you found, steps to reproduce with **fake data only**, and impact.
Please do not test against any production system or real clinic/patient data.

## Supported versions

Only the latest commit on the default branch of this demo is supported. There is
no supported production release.
