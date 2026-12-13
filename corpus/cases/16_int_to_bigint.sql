-- @expect-min: high
-- @status: pass
-- @why: int4 and int8 have different on-disk sizes: full rewrite under ACCESS EXCLUSIVE (measured).
ALTER TABLE orders ALTER COLUMN id TYPE bigint;
