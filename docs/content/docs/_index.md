---
title: Documentation
cascade:
  type: docs
---

LeaseGate brokers short-lived access grants. Start with [Setup](setup), then read [Architecture](architecture) and
[Security](security). `v0.1.0-rc.1` is a published release candidate: OIDC sign-in, PostgreSQL, River jobs, embedded OPA, the UI, and real, opt-in
AWS IAM, EKS and GitHub providers (mock and fake providers remain for development). Real-sandbox validation gates are pending.
Deploying on EKS with ArgoCD? See [Install on EKS with ArgoCD](install-on-eks-argocd).

{{< cards >}}
  {{< card link="setup" title="Setup" subtitle="Run the local mock environment" >}}
  {{< card link="architecture" title="Architecture" subtitle="Components and request flow" >}}
  {{< card link="api" title="API reference" subtitle="OpenAPI contract" >}}
  {{< card link="policy" title="Policy (OPA)" subtitle="Entrypoints and decisions" >}}
  {{< card link="security" title="Security" subtitle="Guarantees and limits" >}}
  {{< card link="runbooks" title="Runbooks" subtitle="Operating LeaseGate" >}}
  {{< card link="release-verification" title="Release verification" subtitle="Checksums, signatures, provenance" >}}
  {{< card link="ui-modes" title="UI modes" subtitle="Embedded or standalone" >}}
  {{< card link="install" title="Install" subtitle="Artifacts and images" >}}
  {{< card link="cli" title="CLI" subtitle="Subcommands" >}}
  {{< card link="contributing" title="Contributing" subtitle="Workflow and gates" >}}
{{< /cards >}}
