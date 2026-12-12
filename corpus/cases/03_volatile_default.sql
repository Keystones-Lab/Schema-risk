-- @expect-min: high
-- @status: known-gap
-- @why: only constant defaults are metadata-only on PG11+. now()/gen_random_uuid() rewrite the table.
ALTER TABLE orders ADD COLUMN created_at timestamptz DEFAULT now();
ALTER TABLE orders ADD COLUMN uid uuid DEFAULT gen_random_uuid();
