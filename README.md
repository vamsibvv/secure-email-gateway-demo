# Secure Email Gateway — Demo

> **DEMO ONLY — fake data only. Do not enter patient information or any real PHI.
> No email is sent. This demo is not HIPAA certified and is not a HIPAA-compliant product.**

A public demo of a HIPAA-compliant secure email *gateway* concept, in the style of
per-recipient adaptive encryption services: encrypt and send when the recipient can
receive securely, hold for secure portal pickup when they cannot, and prove what
happened with an audit log. Never send PHI in clear.

**Live demo:** https://muse.ai/s/secure-email-demo-ixs6xdxzxwdq5oxe/KYfCL8adNavdBpTs17VCJwavDRrI3eP0rXBHCknTK5E

By Vamsi.

## What you can try

### 1. Domain checker
Enter a domain or email address. The page runs live public-DNS lookups
(DNS-over-HTTPS) for MX, SPF, DMARC, MTA-STS, and TLS-RPT, tries to fetch the
MTA-STS policy, and shows a plain-English gateway decision with a readiness
score and the evidence records:

- **Direct encrypted** — PGP/S/MIME key on file, or enforced MTA-STS TLS
- **Attempt TLS with portal fallback** — mail servers exist, no enforced policy confirmed
- **Secure portal pickup** — strict sender policy, or TLS failure at send time
- **Cannot receive email** — no usable MX / null MX; block and alert, never plaintext

Toggles: *recipient key on file* and *standard vs strict sender policy*.

Honest limitation: a web page cannot perform the SMTP TLS handshake with a mail
server, so the checker verdict rests on published DNS/MTA-STS policy. A production
gateway verifies the handshake at send time and falls back to portal pickup on failure.

### 2. End-to-end demo
Five preset scenarios (patient portal, partner-hospital direct TLS, PGP key,
TLS-failure fallback, undeliverable). You play every role:

1. Clinic composes a fake message
2. Gateway encrypts it (AES-256-GCM, WebCrypto) and decides the route
3. Recipient gets a simulated no-PHI notification (or simulated direct delivery)
4. Recipient logs into the portal with password + simulated phone code (MFA)
5. Recipient reads, replies securely (also encrypted), clinic sees the audit log

**Real in the demo:** browser encryption/decryption, routing decision, MFA code
verification, encrypted reply, audit timeline.
**Simulated and labelled:** inbox, notification email, SMS code. No email is sent,
nothing is stored, reload resets everything.

## Run locally

No build step, no dependencies:

```bash
cd secure-email-gateway-demo
python3 -m http.server 8000
# open http://localhost:8000
```

It also works as-is on GitHub Pages (static `index.html` + `app.js` + `styles.css`).

## How the decision engine works

```text
Clinic sends email
        |
        v
Recipient key on file (PGP / S/MIME)? --yes--> Lock the message itself, send direct
        | no
        v
Mail server accepts locked TLS tunnel,
ideally MTA-STS enforced? ----------yes--> Send direct through tunnel,
        | no / handshake fails              verify at send time
        v
Hold encrypted message for portal pickup;
send a no-PHI notification link.
Recipient logs in with MFA, reads, replies securely.
        |
        v
Every step written to an append-only audit log.
Undeliverable domain? Block and alert. Never plaintext.
```

Architecture at a glance (production concept, see `docs/design.md`):

```mermaid
flowchart LR
  Clinic -->|SMTP| Gateway[Postfix gateway]
  Gateway --> Engine[Decision engine - Go]
  Engine -->|TLS / PGP / S-MIME| Recipient[Recipient inbox]
  Engine -->|hold + notify| Portal[Secure portal - Next.js, MFA]
  Engine --> Audit[(Append-only audit log)]
  Engine --> Keys[AWS KMS envelope keys]
  Portal --> DB[(Postgres + S3 Object Lock)]
```

## HIPAA mapping (summary, not legal advice)

- **Encryption is "addressable", not optional** (Security Rule, 45 CFR Part 164):
  implement it where reasonable and appropriate, or document why not and implement
  an equivalent alternative. For email carrying ePHI, OCR's position is effectively
  encrypt wherever reasonable — at rest and in transit.
- **Authentication / MFA:** MFA is not named in the current rule, but person/entity
  authentication and unique user identification are required, and OCR recommends MFA,
  especially for remote access. Portal pickup therefore uses password + phone code.
- **Audit controls + activity review:** recording activity is not enough; logs must be
  regularly reviewed. The design includes alerts and a review workflow, not just logging.
- **Emailing ePHI** is allowed if adequately protected in transit, with the decision documented.
- **January 2025 proposed rule** (not yet law at time of writing) would require encryption
  and MFA with limited exceptions, plus real-time monitoring. This design builds to the
  stricter proposal from the start.
- **Business Associate Agreement (BAA):** a clinic may only use a vendor for ePHI under
  a signed BAA. This demo has no BAA and must only ever use fake data.

## Keys and secrets — hard rule

**No encryption keys, tokens, or passwords are hardcoded anywhere in this repo.**
Demo message keys are generated ephemerally in the browser per message with
WebCrypto (`crypto.subtle.generateKey`, AES-256-GCM), kept only in memory for the
demo session, never exported to storage, and never committed. There are no `.env`
files with real values in this repo, and there never should be.

Production key management (Phase 1+, see design doc):

- **AWS KMS envelope encryption:** a per-message/per-tenant data key encrypts the
  message; KMS (backed by HSMs) wraps that data key. Plaintext data keys exist only
  briefly in memory.
- **Private keys** (PGP/S/MIME, TLS) live in a vault/HSM-backed store, never in code,
  never in GitHub, never on developer laptops.
- **Secrets** (API keys, database credentials) live in AWS Secrets Manager / a vault,
  injected at runtime, rotated, and access-logged.
- Anyone who finds a secret in this repo should treat it as compromised, rotate it,
  and report it — see `SECURITY.md`.

## Roadmap

- **Phase 0 — Public demo (this repo):** domain checker + end-to-end fake flow,
  free static hosting (GitHub Pages / Cloudflare Pages / Vercel), fake data only.
- **Phase 1 — Local Docker MVP:** Postfix, Go decision engine/API, Next.js portal,
  Postgres, Redis queue, S3 Object Lock audit archive, KMS envelope encryption
  (LocalStack locally, no real AWS credentials, synthetic data only),
  OpenDKIM/OpenDMARC, MTA-STS/TLS-RPT, Mailpit for test delivery.
- **Phase 2 — Pilot hardening:** real sending domain with SPF/DKIM/DMARC/MTA-STS,
  dedicated sending IP and warm-up, deliverability monitoring, backups, alerting,
  audit-review workflow, security testing, BAA template and risk analysis.
- **Phase 3 — First clinic:** AWS US region under a signed BAA before any real PHI,
  SOC 2 then HITRUST path, support and incident-response process.

**Production under 10k patients:** the same stack runs in production at that scale.
A few hundred to a couple of thousand messages a day is light load for Postfix, Go,
Postgres, and Next.js. What changes from local to production is hardening — real
KMS/S3, high availability, backups, dedicated IP/reputation, access controls, and
staffed audit review — not a rewrite. Rough AWS infra at that scale is a few hundred
dollars a month; certification, legal/BAA work, deliverability, and support cost more
than servers.

## Safety rules

1. Fake/synthetic data only in this demo, in screenshots, and in issues/PRs.
2. Never enter patient information / PHI into the public demo.
3. Never commit secrets, keys, tokens, passwords, or real audit logs.
4. Do not claim this demo is HIPAA certified or compliant as a product.
5. Real PHI only in a production deployment under a signed BAA, after risk analysis.

## How to cite

If you use this work in research, a paper, a product, or a presentation,
please cite it. GitHub shows a **"Cite this repository"** button from
`CITATION.cff`, which exports APA and BibTeX automatically.

BibTeX:

```bibtex
@software{vamsi_secure_email_gateway_demo_2026,
  author  = {Vamsi},
  title   = {Secure Email Gateway Demo: HIPAA-Compliant Adaptive Email Encryption},
  year    = {2026},
  version = {0.1.0},
  url     = {https://muse.ai/s/secure-email-demo-ixs6xdxzxwdq5oxe/KYfCL8adNavdBpTs17VCJwavDRrI3eP0rXBHCknTK5E},
  note    = {Demo only, fake data only, no email sent, not HIPAA certified}
}
```

Plain text:

> Vamsi (2026). *Secure Email Gateway Demo: HIPAA-Compliant Adaptive Email
> Encryption* (Version 0.1.0) [Software].
> https://muse.ai/s/secure-email-demo-ixs6xdxzxwdq5oxe/KYfCL8adNavdBpTs17VCJwavDRrI3eP0rXBHCknTK5E

Once the GitHub repository is public, cite the repository URL as the
canonical source, and the live demo URL above as the demo. For a formal,
permanent citation, archive a release on Zenodo to mint a DOI and add it
here and to `CITATION.cff`.

## License

Apache-2.0 — see `LICENSE`. Apache-2.0 lets others reuse the code with
attribution and a patent grant.

Copyright 2026 Vamsi.
