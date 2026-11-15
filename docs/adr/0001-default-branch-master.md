# ADR-0001: Default and protected branch is `master`

- Status: Accepted (owner decision, 2026-11-15)
- Supersedes: spec sections 11, 12.1, 12.4 and kickoff references to `main`

## Decision

The repository default and protected branch is `master`. All workflow triggers,
tag-ancestry checks ("tag commit reachable from protected `master`"), branch
protection guidance, CODEOWNERS docs and README links use `master`.

## Context

The handoff spec chose `main` to differ from the reference collector. The owner
overrode this at Phase 0 kickoff. Handoff documents (`CODEX_CLAUDE_KICKOFF.md`,
`leasegate-implementation-plan.md`) are kept local and are never committed.

## Consequences

Where the spec says `main`, read `master`. No other behavior changes.
