# ADR-0013: Keyed pseudonyms in login-denial audit events

- Status: Accepted (Phase 1 residual fixes)
- Requirements: ID-001, audit minimization, no PII in audit or logs
- Amends: ADR-0010 (login denial auditing only; session and CSRF rules stand)

## Context

`session.login.denied` events carried `subject_sha256` and `email_sha256`, unsalted SHA-256 of the issuer-scoped
subject and the lowercased email. An email address is low entropy and guessable: anyone who can read the audit
log could confirm "did alice@example.com try to log in" by hashing a guess. That is a pseudonym in name only.

## Decision

1. Denial events store `subject_hmac` and `email_hmac`, formatted `hmac-sha256:<hex>`, where the value is
   `HMAC-SHA256(key, input)`. Inputs are unchanged: `issuer + "\n" + subject` and `lower(email)`. The old
   `*_sha256` fields are no longer written; existing rows are immutable (hash-chained) and are not rewritten.
2. The key is the server secret `LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY` (`Config.Session.AuditPseudonymKey`,
   `_FILE` supported). Production requires at least 32 bytes and refuses to start without it. Config errors name
   the variable, never the value. The Helm chart takes it from a Secret (`session.auditPseudonymKey`).
3. In dev, if unset, config generates a random per-process key and logs a warning. Pseudonyms then do not
   correlate across restarts, which is acceptable for dev. `session.NewManager` does the same when handed an
   empty key, so there is no code path that falls back to an unkeyed hash.
4. Operators correlate a known identity by computing the HMAC with the key (an offline, key-holder-only
   operation). Rotating the key breaks correlation with earlier events; keep the old key for investigations
   or accept the break. No key id is stored in Phase 1.

## Consequences

- Audit readers without the key cannot confirm a guessed email or subject.
- The key is a new secret to provision and protect; leaking it reduces the scheme to the old guessability.
- The audit log never contains the email, subject or raw hash; login logs carry only the fixed policy reason.
