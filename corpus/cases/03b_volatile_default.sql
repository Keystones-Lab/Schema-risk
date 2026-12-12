-- @expect-min: high
-- @status: pass
-- @why: gen_random_uuid() is VOLATILE: every row needs its own value, so Postgres rewrites the table (measured).
ALTER TABLE orders ADD COLUMN uid uuid DEFAULT gen_random_uuid();
