---
title: "Key rotation"
weight: 4
---

## When to use

Scheduled credential rotation or suspected exposure of a provider, identity or webhook secret.

## Preconditions

Use the approved secret manager and Kubernetes Secret delivery process. Know which workload consumes each secret and
whether the issuer supports overlapping credentials. Keep old credentials only for the minimum controlled overlap.

`internal/config/config.go` loads string values from `<NAME>_FILE`. Confirm deployment mounts/references; the chart's
`existingSecret` settings do not imply that every optional integration has a built-in chart setting.

## Steps

1. Inventory consumers without displaying values:

   | Credential | Actual configuration / action |
   | --- | --- |
   | GitHub App private key | Worker: `LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE`; App identity: `LEASEGATE_PROVIDERS_GITHUB_APP_ID`. Issue a replacement App key, mount through a Kubernetes Secret, then revoke the old key after verification. |
   | AWS workload identity/role | SDK default credential chain, not a LeaseGate static-key variable (`internal/config/config.go`). Rotate role trust/workload identity at the platform; retain account and scope restrictions. |
   | Session/cookie keys | No configurable shared session secret or cookie signing key exists in `internal/config/config.go`. Sessions use random tokens stored as hashes (`internal/auth/session/manager.go`). Secret rollout does not invalidate existing sessions; use the supported session revocation process for the incident. No bulk session-revocation operator command was verified. |
   | Audit pseudonym key | `LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY_FILE`; this keys audit pseudonyms, not cookies. Rotation changes correlation across periods. |
   | Slack signing secret | API: `LEASEGATE_SLACK_SIGNING_SECRET_FILE`; coordinate issuer cutover and rollout. Production requires file provenance (`internal/config/channels.go`). |
   | OIDC client secret | `LEASEGATE_OIDC_CLIENT_SECRET_FILE`; coordinate with issuer, update Kubernetes Secret and roll API. |
   | GitHub link OAuth client secret | If enabled, `LEASEGATE_GITHUB_LINK_CLIENT_SECRET_FILE`; distinct from the App private key. |

2. Deliver replacement values directly from the secret manager into Kubernetes Secrets and protected file mounts. Do not
   echo secrets, put them in command arguments, log them, or use literal-value CLI examples. The exact secret-manager
   update command is installation-specific and unverified here.
3. Restart only affected workloads after secret delivery. For credentials shared by both, installation example:

   ```sh
   kubectl -n leasegate rollout restart deployment/leasegate-api deployment/leasegate-worker
   kubectl -n leasegate rollout status deployment/leasegate-api
   kubectl -n leasegate rollout status deployment/leasegate-worker
   leasegate doctor
   ```

4. Validate login, signed webhook intake and read-only provider discovery as applicable. In an authorized sandbox, prove
   out-of-scope/protected targets remain denied. Revoke superseded issuer credentials and repeat checks.

## Verify

Old credentials fail at the issuer; new credentials work only in intended scopes. Relevant deny-case tests:
`TestAWSProtectedRole` (`internal/jobs/awsiam_integration_test.go`), `TestGitHubInstallationRegistry`
(`internal/jobs/github_integration_test.go`), and `TestSlackVerify` (`internal/channels/slack/verify_test.go`).
These do not prove a live rotation; preserve installation-specific results.

## Evidence to keep

Secret version identifiers (never values), issuer revocation time, rollout revision, deny-case results and redacted checks.

## What NOT to do

Do not grant broader roles during rotation, copy secrets into tickets, retain exposed credentials for rollback, or assume
rolling API pods revokes database-backed browser sessions.
