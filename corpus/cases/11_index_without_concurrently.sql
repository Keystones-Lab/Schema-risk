-- @expect-min: medium
-- @status: pass
-- @why: SHARE lock blocks all writes for the whole build, and there is no lock_timeout, so it can also queue behind long transactions.
CREATE INDEX idx_users_name ON users(name);
