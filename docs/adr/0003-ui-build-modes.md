# ADR-0003: UI build modes (embedded and standalone)

Status: Accepted (Phase 0 proof)

## Context

Spec 11.1 requires both an embedded and a standalone UI at every tagged release. They are
packaging variants of one frontend, not two applications.

## Decision

- One source tree (`apps/web`, React + TypeScript + Vite + Tailwind + shadcn/ui, one npm lockfile).
- `npm run build:embedded` -> `apps/web/dist-embedded`; `npm run build:standalone` -> `apps/web/dist-standalone`.
  Only the output directory differs (via Vite `--mode`); base path, code and assets are identical.
  Phase 0 evidence shows both bundles are byte-identical and repeat builds are deterministic.
- Embedded: `scripts/stage-web-embed.sh` copies `dist-embedded` into `internal/webui/dist/` (gitignored), then
  `go build -tags embedded_ui` embeds it (`//go:embed all:dist`, only in `ui_embedded.go`).
- Headless/standalone: `go build` without the tag. `ui_headless.go` has no assets and compiles with no `dist` directory;
  `/` returns 404. The `dist-standalone` bundle is served by a separate static server
  (`ghcr.io/arush-sal/leasegate-web`, `leasegate-web_<version>.tar.gz`).
- Both binaries share `internal/httpserver`. `/api/v1/*` and `/health/*` responses are identical in both modes (parity tests);
  `GET /api/v1/version` additionally reports the compiled `ui` mode.
- Embedded SPA fallback serves `index.html` for extension-less unknown paths, but never for `/api`, `/auth`, `/health`,
  `/healthz` or `/metrics` (404 JSON for `/api`, `/auth`; plain 404 otherwise). Missing files with an extension 404.
- Headers: CSP `default-src 'self'` with `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`;
  `assets/*` are `immutable` one-year, `index.html` is `no-cache`.

## Same-origin API

The UI calls relative `/api/v1/...` only. In standalone mode an Ingress/reverse proxy must route `/` to the static
server and `/api`, `/auth`, `/health*` to the Go backend under one origin. No backend URL, OIDC client secret,
token or credential is baked into the bundle; nothing is stored in `localStorage`.

## Runtime configuration (not implemented yet)

Non-secret deployment settings (e.g. public base URL, product name) will be served as `/config.json` by the web-serving layer
(Go in embedded mode, the static server/init container in standalone mode) and fetched at startup. It must never contain secrets.

## Cookie scope

Go is the confidential OIDC client to Dex and issues the session cookie: `Secure`, `HttpOnly`, `SameSite=Lax` or stricter,
host-only (no `Domain` attribute), `Path=/`. This requires UI and API to share an origin; a split-origin deployment is unsupported
because it would need cross-site cookies and CORS. CSRF defenses are added with the first write endpoint.

## Consequences

Standalone adds an operational dependency on correct proxy routing. The embedded build requires a staging step before
`go build`; headless builds never do. CI must build and test both tag sets (`go test -race ./...` and `-tags embedded_ui`).
Note: `go ./...` also descends into `apps/web/node_modules`; tooling should exclude it.
