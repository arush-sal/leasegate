---
title: Security
weight: 5
---

## Guarantees in Phase 1 (mock providers)

- Deny by default: the guard runs before every provider mutation and unknown or stale evidence fails closed.
- Stale discovery evidence holds new grants **and** revocations (no provider call) and raises an alert.
- `ACTIVE` is recorded only after the provider state is read back; `REVOKED` only after the revoke is verified.
- Audit rows are hash-chained and append-only at the database level.
- Production mode refuses to start with the mock provider, so Phase 1 cannot be deployed to production by construction.

## Limits

- Revocation removes the grant edge. Sessions or credentials already issued by a provider may persist until they expire; the UI says so.
- A shared grant whose ownership is ambiguous is held, marked `REVOKE_OVERDUE` with reason `AMBIGUOUS_OWNERSHIP`, and alerted. This is a proposed default, not yet confirmed by the owner.
- No real provider has been tested. Sandbox validation gates (`tests/sandbox/README.md`) are pending authorization.

Report vulnerabilities as described in [SECURITY.md](https://github.com/arush-sal/leasegate/blob/master/SECURITY.md).

## Threat model

[Threat model and control evidence]({{< relref "threat-model.md" >}}) describes implemented controls, test coverage and residual risks.

The Phase 1 statements above are retained historical scope notes; consult the threat model for current source evidence.
