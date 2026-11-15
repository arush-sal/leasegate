-- +goose Up
-- Phase 3 (EKS-001): a registered EKS cluster (provider 'eks', scope_key =
-- eks.ClusterKey) carries the admin allowlist of access policy ARNs and
-- namespaces (eks.ClusterConfig JSON). Only eks scopes have one, and an
-- approved eks scope must.
ALTER TABLE approved_provider_scopes
  ADD COLUMN eks_config jsonb CHECK (eks_config IS NULL OR jsonb_typeof(eks_config) = 'object'),
  ADD CONSTRAINT approved_provider_scopes_eks_config CHECK (
    (provider = 'eks' OR eks_config IS NULL) AND (provider <> 'eks' OR status <> 'approved' OR eks_config IS NOT NULL));

-- +goose Down
ALTER TABLE approved_provider_scopes
  DROP CONSTRAINT approved_provider_scopes_eks_config,
  DROP COLUMN eks_config;
