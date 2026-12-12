-- @expect-min: medium
-- @status: pass
-- @why: builds a unique index while blocking writes. Use CREATE UNIQUE INDEX CONCURRENTLY, then ADD CONSTRAINT ... USING INDEX.
-- @note: currently passes only through the generic 'unmodelled ALTER TABLE' fallback, not a real rule.
ALTER TABLE users ADD CONSTRAINT u_email UNIQUE (email);
