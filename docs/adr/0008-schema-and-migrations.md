# ADR-0008: Schema, migrations and store conventions (Phase 1 Step F)

- Status: Accepted (Phase 1 Step F, 2026-11-15)
- Requirements: CORE-005, CORE-006, OPS-002, TF-001, spec 8.1-8.3, 11
- Evidence: `migrations/`, `sqlc.yaml`, `sql/queries/`, `internal/storage/postgres/`, `internal/audit/`

## Decision

1. **Goose single-file migrations** `migrations/NNNNN_name.sql` with `-- +goose Up` / `-- +goose Down`
   sections (deviation from the spec's `.up.sql`/`.down.sql` pairs), embedded by `migrations.FS`. Every file
   has a working Down; `make test-migrations` runs up, down and up again per step on PostgreSQL 18.7.
2. **River owns its job tables.** The spec's `jobs` table is River's `river_job`, created by `rivermigrate`
   inside `leasegate migrate` (W3), not by goose. The spec index `jobs(next_run_at, lease_until)` lands on
   `outbox(next_attempt_at, lease_until) WHERE state='PENDING'`.
3. **PKs are `uuid DEFAULT uuidv7()`** (PostgreSQL 18 built-in), which sets the minimum server version to 18.
   Timestamps are `timestamptz`; enums are `text` + `CHECK` lists that must equal the Go constants in
   `internal/domain` (the migration test compares both directions).
4. **Invariants live in the database too**: activation and revocation evidence (`ACTIVE` needs
   `activated_at`, `REVOKED` needs `revoke_verified_at`, `expires_at = activated_at + duration`), the 3600 s
   emergency cap on requests and grants, non-blank rejection and early-revoke reasons, immutable requested and
   approved scope (triggers), immutable provider operation identity, one live `(provider, edge_key)`
   assignment, an observed edge is never removable, and append-only `audit_events` / `policy_decisions`
   (UPDATE/DELETE/TRUNCATE rejected by trigger). Nullable CHECK operands use `coalesce` so NULL cannot pass.
5. **sqlc** (`pgx/v5`, `uuid -> github.com/google/uuid.UUID`, `timestamptz -> time.Time`, pointers for NULL)
   generates `internal/storage/postgres/db`; `make check-generated` fails on drift.
6. **Transitions** go through `postgres.TransitionRequest/TransitionGrant`, which apply the typed
   `internal/domain` tables and a version-conditional `UPDATE ... WHERE id AND state AND version`
   (0 rows = `domain.ErrConcurrentStateChanged`).
7. **Audit chain** is per entity: `seq = last+1`, `hash = sha256(prev_hash || deterministic JSON)` over a
   jsonb-canonical, redacted payload and microsecond timestamps, so `audit.VerifyChain` can recompute it from
   stored rows. It is tamper-evident, not tamper-proof against a database superuser (off-platform checkpoints
   are Phase 6).

## Consequences

- Rolling back below 00005 drops the audit chain; production rollouts never run Down (spec 13.2: no
  destructive schema drop in ordinary rollout).
- Workstream query files (`sessions.sql`, `api_reads.sql`, `jobs.sql`) only add queries; only F-owned
  migrations change `models.go`.
