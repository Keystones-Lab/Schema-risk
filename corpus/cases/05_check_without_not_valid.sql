-- @expect-min: medium
-- @status: pass
-- @why: full scan under ACCESS EXCLUSIVE. Use NOT VALID, then VALIDATE CONSTRAINT.
-- @note: currently passes only through the generic 'unmodelled ALTER TABLE' fallback, not a real rule.
ALTER TABLE orders ADD CONSTRAINT chk_amount CHECK (amount > 0);
