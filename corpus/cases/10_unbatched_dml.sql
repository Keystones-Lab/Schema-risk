-- @expect-min: medium
-- @status: known-gap
-- @why: updates/deletes every row in one transaction: row locks, table bloat, replication lag.
UPDATE users SET status = 'active';
DELETE FROM sessions;
