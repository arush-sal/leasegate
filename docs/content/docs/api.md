---
title: API reference
weight: 3
---

The contract is [`api/openapi.yaml`](https://github.com/arush-sal/leasegate/blob/master/api/openapi.yaml). TypeScript types
for the web client are generated from it (`make generate`) and drift is rejected by `make check-generated`; the spec is linted
with `make lint-openapi`.

Write endpoints require a session, a CSRF token (`X-CSRF-Token`, obtained from `GET /api/me`) and pass the OPA decision and
the guard. Responses never include secrets.
