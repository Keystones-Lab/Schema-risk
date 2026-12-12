-- @expect-min: high
-- @status: known-gap
-- @why: serial columns and GENERATED ... STORED columns fill every existing row: full table rewrite.
ALTER TABLE users ADD COLUMN id2 bigserial;
ALTER TABLE users ADD COLUMN a2 int GENERATED ALWAYS AS (a * 2) STORED;
