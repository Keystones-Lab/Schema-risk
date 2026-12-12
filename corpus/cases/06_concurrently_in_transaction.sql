-- @expect-min: high
-- @status: known-gap
-- @pg-error: true
-- @why: Postgres refuses CREATE INDEX CONCURRENTLY inside a transaction block. The migration fails.
BEGIN;
CREATE INDEX CONCURRENTLY idx_users_email ON users(email);
COMMIT;
