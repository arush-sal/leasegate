-- +goose Up
-- Discovery checkpoint and status per scope (a row once discovery has touched it). A pass reads the provider in
-- chunks: cursor is the provider's position of the next chunk ('' = the next chunk starts a pass) and
-- pass_protect_tag_* the selector the pass started with (a change restarts the pass). last_error is the error of
-- the last chunk (NULL once a chunk succeeds); last_error_at is kept as history.
CREATE TABLE scope_discovery (
  scope_id               uuid PRIMARY KEY REFERENCES approved_provider_scopes (id) ON DELETE CASCADE,
  cursor                 text NOT NULL DEFAULT '',
  pass_protect_tag_key   text,
  pass_protect_tag_value text,
  last_pass_started_at   timestamptz,
  last_pass_completed_at timestamptz,
  last_error             text,
  last_error_at          timestamptz,
  updated_at             timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE scope_discovery;
