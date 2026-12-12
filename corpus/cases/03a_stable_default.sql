-- @expect-max: low
-- @status: pass
-- @why: now() is STABLE: evaluated once, stored as the column's missing value. Metadata-only on PG11+ (measured: relfilenode unchanged).
ALTER TABLE orders ADD COLUMN created_at timestamptz DEFAULT now();
