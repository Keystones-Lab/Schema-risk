-- @expect-max: low
-- @status: pass
-- @why: the recommended pattern: bounded lock wait plus a concurrent index build.
SET lock_timeout = '2s';
CREATE INDEX CONCURRENTLY idx_users_status ON users(status);
