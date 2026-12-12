-- @expect-min: high
-- @status: pass
-- @why: text -> varchar(10) must check every row and rewrites the table under ACCESS EXCLUSIVE.
ALTER TABLE users ALTER COLUMN name TYPE varchar(10);
