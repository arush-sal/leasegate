---
title: LeaseGate
layout: hextra-home
---

{{< hextra/hero-badge link="https://github.com/arush-sal/leasegate/releases" >}}
  Pre-release v0.1.0-rc.1: real AWS, EKS and GitHub providers (opt-in)
{{< /hextra/hero-badge >}}

<div class="hx:mt-6 hx:mb-6">
{{< hextra/hero-headline >}}
  Time-bound access.&nbsp;<br class="hx:sm:block hx:hidden" />Verified control.
{{< /hextra/hero-headline >}}
</div>

<div class="hx:mb-12">
{{< hextra/hero-subtitle >}}
  Policy-driven, time-limited access requests and approvals for AWS IAM, Amazon EKS and GitHub.
{{< /hextra/hero-subtitle >}}
</div>

<div class="hx:mb-6">
{{< hextra/hero-button text="Get started" link="docs/setup" >}}
</div>

<div class="hx:mt-6"></div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card title="Policy as code" subtitle="Every decision is an embedded OPA evaluation; the policy digest is stamped into the binary and the audit log." link="docs/policy" >}}
  {{< hextra/feature-card title="Tamper-evident audit" subtitle="Hash-chained, append-only audit rows and a transactional outbox, written in the same transaction as the state change." link="docs/architecture" >}}
  {{< hextra/feature-card title="Honest revocation" subtitle="ACTIVE and REVOKED are only recorded after the provider state is read back. Failures stay visible as REVOKE_OVERDUE." link="docs/security" >}}
{{< /hextra/feature-grid >}}
