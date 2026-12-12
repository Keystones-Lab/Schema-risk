-- @expect-min: high
-- @status: pass
-- @why: the README's own headline example. text -> varchar(50) rewrites the table.
ALTER TABLE users ALTER COLUMN status TYPE VARCHAR(50);
