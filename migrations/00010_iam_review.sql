-- +goose Up
-- Phase 2 (IAM-003, T-07): an approval binds the exact IAM review the approver
-- saw (awsiam.BuildReview digest). Broader or uncertain scope needs the
-- approver's explicit acknowledgment of that digest; the worker re-derives the
-- review from live readback at preflight and blocks on any digest change.
ALTER TABLE approvals
  ADD COLUMN iam_review_digest text CHECK (iam_review_digest IS NULL OR iam_review_digest ~ '^sha256:[0-9a-f]{64}$'),
  ADD COLUMN broader_scope_acknowledged boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT approvals_ack_needs_digest CHECK (NOT broader_scope_acknowledged OR iam_review_digest IS NOT NULL);

-- +goose Down
ALTER TABLE approvals
  DROP CONSTRAINT approvals_ack_needs_digest,
  DROP COLUMN broader_scope_acknowledged,
  DROP COLUMN iam_review_digest;
