-- +goose Up
-- IAM-005 / T-08: the per-grant residual exposure bound (STS session lifetime or propagation) from the IAM review the
-- worker bound to the approval before its write. It is frozen once the grant is active, so the disclosure for an
-- ever-active grant is the bound in force when access was granted, not the 12 h STS maximum and not a later live review.
-- AWS grants only; NULL on grants activated before this migration (the API then discloses the 12 h maximum).
ALTER TABLE grants
  ADD COLUMN residual_kind text CHECK (residual_kind IN ('STS_SESSION', 'PROPAGATION')),
  ADD COLUMN residual_max_seconds bigint CHECK (residual_max_seconds BETWEEN 0 AND 43200),
  ADD CONSTRAINT grants_residual_pair CHECK ((residual_kind IS NULL) = (residual_max_seconds IS NULL)),
  ADD CONSTRAINT grants_residual_aws CHECK (residual_kind IS NULL OR provider = 'aws');

-- +goose StatementBegin
CREATE FUNCTION grants_residual_frozen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.activated_at IS NOT NULL AND (NEW.residual_kind IS DISTINCT FROM OLD.residual_kind
     OR NEW.residual_max_seconds IS DISTINCT FROM OLD.residual_max_seconds) THEN
    RAISE EXCEPTION 'grants: residual bound is frozen once active' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER grants_residual_frozen BEFORE UPDATE ON grants
  FOR EACH ROW EXECUTE FUNCTION grants_residual_frozen();

-- +goose Down
DROP TRIGGER grants_residual_frozen ON grants;
DROP FUNCTION grants_residual_frozen();
ALTER TABLE grants
  DROP CONSTRAINT grants_residual_aws,
  DROP CONSTRAINT grants_residual_pair,
  DROP COLUMN residual_max_seconds,
  DROP COLUMN residual_kind;
