---
title: UI modes
weight: 8
---

| Mode | Binary | Image tag | Notes |
|---|---|---|---|
| Embedded | `leasegate` (`-tags embedded_ui`) | `<version>-embedded` | The API serves the UI; one deployment |
| Standalone | `leasegate-headless` + `leasegate-web` bundle | `<version>-headless` and `leasegate-web:<version>` | UI is a static bundle behind an Ingress that splits `/api` and `/auth` |

Both modes are built from the same sources and their static assets are byte-identical. Neither bundles Dex or PostgreSQL.
Choose with Helm `frontend.mode`.
