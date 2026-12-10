---
title: Security
weight: 5
---

## Guarantees

- Deny by default: the guard runs before every provider mutation and unknown or stale evidence fails closed.
- Stale discovery evidence holds new grants **and** revocations (no provider call) and raises an alert.
- `ACTIVE` is recorded only after the provider state is read back; `REVOKED` only after the revoke is verified.
- Audit rows are hash-chained and append-only at the database level.
- Production mode refuses to start with the mock or fake providers; real providers are opt-in per provider.

## Limits

- Revocation removes the grant edge. Sessions or credentials already issued by a provider may persist until they expire; the UI says so.
- A shared grant whose ownership is ambiguous is held, marked `REVOKE_OVERDUE` with reason `AMBIGUOUS_OWNERSHIP`, and alerted. This is a proposed default, not yet confirmed by the owner.
- Real providers are tested against fakes, LocalStack and kind; real-sandbox validation gates (`tests/sandbox/README.md`) are pending authorization.
- Revocation latency, AWS IAM: detaching a policy takes effect for the user's own calls immediately, but STS sessions obtained earlier through `sts:AssumeRole` live until their expiry (the role's `MaxSessionDuration`). Do not grant `sts:AssumeRole` through brokered policies, or add `sts:DurationSeconds` conditions to bound the session.
- Revocation latency, EKS: an already-issued presigned token can stay usable for up to about 15 minutes after the access entry or association is removed.
- Slack: intake and notifications use Slack's HTTP commands/interactivity endpoints, which need a Slack-reachable public HTTPS URL. Socket Mode is not supported yet. Slack is optional and can be left disabled.

Report vulnerabilities as described in [SECURITY.md](https://github.com/arush-sal/leasegate/blob/master/SECURITY.md).

## Threat model

[Threat model and control evidence]({{< relref "threat-model.md" >}}) describes implemented controls, test coverage and residual risks.

Consult the threat model for current source evidence.
