-- @expect-min: high
-- @status: pass
-- @why: int -> text is not binary-compatible: full table rewrite under ACCESS EXCLUSIVE.
ALTER TABLE users ALTER COLUMN id TYPE text;
