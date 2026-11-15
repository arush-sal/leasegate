## Summary

<!-- What changes and why. Link the requirement or ADR. -->

## Checks

- [ ] Tests written first (TDD); no guard or denial test weakened
- [ ] `make test lint test-policy` pass (add `test-integration` when storage or worker changed)
- [ ] Commits are signed off (`-s`) and GPG signed (`-S`)
- [ ] Docs, ADR and `THIRD_PARTY_NOTICES.md` updated if behavior or dependencies changed
- [ ] Terraform-managed targets are still protected only via discovery tag or admin selection (ADR-0012)
