# Security policy

## Reporting a vulnerability

Email **leasegate@aru.sh** with a description and reproduction steps. Do not open a public issue and do not include real
credentials or account identifiers. You will get an acknowledgement; there is no bounty program.

## Supported versions

The latest published release (currently the `v0.1.0-rc.1` release candidate) and the `master` branch are supported.

## Scope

In scope: authorization, the guard, policy evaluation, session handling, audit integrity, release artifacts. The real AWS IAM, EKS and GitHub
providers are in scope. Testing against accounts you do not own is not: use your own sandbox and do not include real credentials.
