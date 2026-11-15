-- name: InsertOutbox :one
INSERT INTO outbox (topic, key, payload) VALUES ($1, $2, $3) RETURNING id;
