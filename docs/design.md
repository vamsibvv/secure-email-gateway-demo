# Design: HIPAA Secure Email Gateway

> Demo/design document. Fake data only in the demo. Do not enter patient
> information. No email is sent by the demo. Not HIPAA certified.
> This document is not legal advice.

## 1. Problem

Clinics need to email patient information — results, referrals, bills — but normal
email is like a postcard: readable in transit and at rest in inboxes the clinic does
not control. HIPAA's Security Rule requires protecting electronic protected health
information (ePHI), authenticating who accesses it, and recording and regularly
reviewing system activity. Email was a leading location of large healthcare breaches
in recent OCR reporting, so "just email it" is not a defensible default.

Existing secure-email services solve this with a gateway that sits in front of a
clinic's existing Microsoft 365 / Google Workspace mail and adaptively encrypts
per recipient, rather than replacing the mailbox. This design follows that shape:
**encrypt and send when possible, hold and notify when not, prove it with audit.**

## 2. HIPAA ground rules the design builds to

- **Encryption "addressable" ≠ optional.** Assess, implement where reasonable and
  appropriate, otherwise document why not and implement an equivalent alternative.
  Retain documentation (six years under the rule). For ePHI email, encrypt in
  transit and at rest as the default.
- **Authentication:** unique user identification is required; person/entity
  authentication is a standard; MFA is recommended by OCR and expected for remote
  access. Portal and admin access therefore require MFA.
- **Audit controls + information system activity review:** record activity *and*
  review it regularly, with a written policy for what is logged, review frequency,
  and retention — the current rule leaves those choices to the organisation.
- **Emailing ePHI** over open networks is allowed if adequately protected, with
  the risk decision documented.
- **Cloud/business associates:** a provider holding ePHI is a business associate
  even if data is encrypted and no-view. Control responsibilities must be split
  in writing; a BAA is required before real PHI.
- **January 2025 proposed rule** (proposal, not law at time of writing): encryption
  and MFA required with limited exceptions, real-time monitoring/alerting. Build to
  the stricter proposal now; it is also the sales story.
- **Breach safe harbour:** ePHI encrypted in accordance with the Security Rule,
  with keys uncompromised, is not "unsecured" PHI for breach-notification purposes.
  Key protection is therefore part of the compliance story, not an afterthought.

## 3. The five jobs (+ paperwork)

1. **Front door** — receive mail from the clinic, deliver mail out (Postfix).
2. **Decision brain** — per recipient, choose PGP/S/MIME direct, TLS direct, or
   portal hold. Never plaintext PHI.
3. **Locked pickup room** — small portal: MFA login, read, download, secure reply,
   expiry. Not a mailbox clone.
4. **Keys** — envelope encryption; master keys in KMS/HSM, never in code.
5. **CCTV logbook** — append-only, hash-chained audit log, alerts, review workflow.
6. **Paperwork** — BAA, risk analysis, documented encryption/authentication/audit
   decisions, cloud responsibility matrix.

## 4. Decision engine logic

For each recipient, in order:

1. **Key on file?** If a verified PGP public key or S/MIME certificate exists for
   the recipient, lock the message itself for that person and send direct.
2. **Locked tunnel?** Look up MX and MTA-STS policy; at send time, require
   STARTTLS with a valid certificate matching the MX host. If MTA-STS mode is
   `enforce`, TLS failure means do not deliver direct. DANE/TLSA where available
   strengthens this check.
3. **Otherwise hold.** Encrypt the message at rest, store it for portal pickup,
   send a notification email containing no PHI and no subject-line PHI.
4. **Undeliverable?** No MX / null MX: block, alert the clinic, audit. No fallback
   to plaintext, ever.

Clinic policy can override toward safety, e.g. force portal for patients, allow
direct TLS only for partner organisations, strict mode requiring enforced MTA-STS.
Every decision, evidence, and fallback is audit-logged with its rationale — that
record is the documented decision HIPAA expects.

Demo note: the public demo checker uses DNS-over-HTTPS and, where CORS allows,
fetches the MTA-STS policy file. It cannot run the SMTP handshake; production
verifies the handshake at send time.

## 5. Message flows

### Direct delivery
Clinic → gateway (authenticated submission) → policy + recipient checks →
encrypt (message-level if key, otherwise TLS tunnel) → deliver → audit
(`composed`, `encrypted`, `route_decided`, `delivered_direct`, TLS evidence).

### Portal pickup
Clinic → gateway → encrypt at rest → store with expiry (default 30 days, open
decision) → no-PHI notification via transactional sender → recipient opens link →
MFA login (password + TOTP/authenticator; SMS only as a weaker fallback) →
decrypt in portal session → read/download/reply → audit every step, including
failed logins. Expired messages are crypto-shredded (delete wrapped data key)
and the deletion is logged.

### Secure reply / inbound
Portal reply is encrypted the same way and delivered to the clinic through the
gateway, or held for clinic portal pickup if the clinic prefers. Inbound mail to
the clinic can be scanned, authenticated (SPF/DKIM/DMARC), and delivered to the
existing mailbox; inbound PHI handling follows the same never-plaintext-outbound rule.

### Failure, retry, expiry
Transient SMTP failures retry with backoff from a queue (Redis/SQS); permanent
failures alert the clinic and offer portal fallback where policy allows. TLS
downgrade attempts are treated as failures, not as a reason to send in clear.

## 6. Portal and identity

Patient portal pages: login, message list, message view, reply, expiry notice.
Clinic admin: users/roles, recipient policies, key directory, audit search/review,
alerts, domain health (SPF/DKIM/DMARC/MTA-STS), BAA/status documents.

Identity rules: unique accounts, MFA required for portal and admin, strong
password policy or passkeys/WebAuthn, session timeout, login throttling, and
audit of authentication successes and failures. Notification links are
single-purpose, expiring, and contain no PHI; the link alone never grants access —
MFA login does.

## 7. Tech stack

Deliberately boring and standard; compliance trust beats novelty.

| Piece | Choice | Why |
|---|---|---|
| Mail transport | Postfix | Battle-tested MTA, STARTTLS, policy hooks |
| Mail auth | OpenDKIM, OpenDMARC, SPF, MTA-STS, TLS-RPT | Deliverability + anti-spoofing |
| Decision engine/API | Go | Concurrency, single binary, good crypto/TLS libraries |
| Message crypto | TLS 1.2/1.3, OpenSSL (S/MIME), GnuPG (PGP) | Standard, auditable |
| Portal | Next.js (React) | Small, accessible patient/admin UI |
| Database | Postgres (encrypted, PITR backups) | Metadata, users, policies, audit index |
| Object storage | S3 Object Lock | Encrypted messages/attachments, immutable audit archive |
| Queue/cache | Redis (local) / SQS+Redis (prod) | Retry, rate limits, sessions |
| Keys/secrets | AWS KMS, Secrets Manager | HSM-backed keys, runtime secret injection |
| Local dev | Docker Compose, Mailpit, LocalStack | No real AWS credentials, synthetic data only |
| Production | AWS US region, Terraform, dedicated sending IPs | BAA-eligible services, repeatable infra |
| Observability | OpenTelemetry, Prometheus/Grafana, alerting | Monitoring + audit-review evidence |

Same stack locally and in production for under 10,000 patients. Expected load
(hundreds to a few thousand messages/day) is light; production work is hardening,
deliverability/reputation, HA, backups, and access control — not a rewrite.

## 8. Data, keys, and audit

Core data model: tenants (clinics), users/roles, recipient policies, recipient
keys/certificates, messages (metadata + encrypted object pointer), delivery
attempts, portal sessions, audit events, domains and their DNS health.

Envelope encryption: generate a fresh data key per message; encrypt the message
with AES-256-GCM; wrap the data key with a KMS key; store only the wrapped key.
Plaintext data keys exist only briefly in memory. Tenant separation via per-tenant
KMS keys/grants. Crypto-shredding by deleting wrapped keys at expiry/retention end.

**No keys in code, ever.** Demo keys are ephemeral browser WebCrypto keys.
Production private keys live in vault/HSM-backed storage; secrets live in Secrets
Manager; nothing secret is committed to GitHub, put in `.env` examples with real
values, or shared in chat/tickets. See `SECURITY.md`.

Audit events are append-only and hash-chained (each event includes the previous
event's hash), archived to S3 Object Lock, and searchable for review. Example event:

```json
{
  "event": "route_decided",
  "tenant": "demo-clinic",
  "message_id": "msg_demo_123",
  "recipient_domain": "gmail.com",
  "route": "portal",
  "rationale": "patient policy: force portal",
  "prev_hash": "…",
  "hash": "…"
}
```

Alerts cover failed-login bursts, TLS downgrade/failure spikes, queue backlog,
bounce spikes, and audit-chain verification failure. A named human reviews audit
reports on a written schedule; review completion is itself logged.

## 9. Security and compliance mapping

| Enforcement theme | Design answer |
|---|---|
| No encryption / plaintext PHI | Per-recipient decision engine, never-clear rule, encryption at rest + in transit |
| Weak authentication, MFA disabled | MFA required for portal/admin, unique IDs, throttling, auth audit |
| Logs never reviewed | Alerts, review workflow/schedule, review completion logged |
| No risk analysis / undocumented decisions | Decision rationale in audit log, risk-analysis and policy docs as product artefacts |
| Cloud responsibility unclear | BAA + written control-responsibility matrix before real PHI |
| Breach notification exposure | Proper encryption + key protection for safe harbour; incident plan |

Hard rules: no real PHI until BAA + risk analysis + production hardening; fake
data only in demos, screenshots, issues, and tests; no secrets in code or GitHub;
do not market the demo as HIPAA certified.

## 10. Build order

- **Phase 0 — Public demo (this repo):** static domain checker + end-to-end fake
  flow, free hosting, design doc. Goal: feedback and a shareable link.
- **Phase 1 — Local Docker MVP:** Postfix + Go engine + Next.js portal + Postgres
  + Redis + Mailpit + LocalStack KMS/S3. Synthetic data only. Goal: a clinic-shaped
  flow running end to end on a laptop.
- **Phase 2 — Pilot hardening:** real domain/DNS, dedicated IP warm-up,
  deliverability monitoring, backups/HA, pen-test fixes, BAA template, policies.
- **Phase 3 — First clinic:** AWS US region under BAA, onboarding, support,
  incident response, SOC 2 path, then HITRUST evaluation.

## 11. Risks

- **Deliverability/reputation:** the hardest operational problem; spam-folder
  delivery kills clinic trust faster than missing features.
- **Key management UX:** PGP/S/MIME key discovery and verification are painful;
  portal fallback must stay excellent.
- **Certification cost/time:** SOC 2 / HITRUST, legal, and audit review staffing
  cost more than servers at small scale.
- **Scope creep:** full mailboxes, calendar, EHR integrations, and marketing email
  are different products; gateway first.
- **Demo abuse:** any public send function will be abused; demo sending, if added,
  must be allowlisted and rate-limited, with no PHI.

## 12. Open decisions

- Portal message expiry default (30 days assumed)
- Force-portal for patients as default route (assumed yes)
- MFA method order: TOTP/authenticator first, SMS fallback? Passkeys when?
- Certification order: SOC 2 before HITRUST (assumed)
- License for public code (Apache-2.0 draft in this repo — confirm before publishing)
- Repo visibility (public vs private) and final repo name
- Sending provider for notifications in pilot (e.g. SES/Resend under appropriate terms/BAA analysis)
