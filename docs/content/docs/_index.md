---
title: Documentation
cascade:
  type: docs
---

LeaseGate brokers short-lived access grants. Start with [Setup](setup), then read [Architecture](architecture) and
[Security](security). Phase 1 ships the foundation only: Dex sign-in, PostgreSQL, River jobs, embedded OPA, a minimal UI
and **mock providers**. Real AWS, EKS and GitHub adapters arrive in later phases.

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
