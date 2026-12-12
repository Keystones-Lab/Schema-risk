-- @expect-min: medium
-- @status: known-gap
-- @why: scans the whole table under ACCESS EXCLUSIVE. On PG12+ add CHECK (col IS NOT NULL) NOT VALID, VALIDATE it, then SET NOT NULL.
ALTER TABLE users ALTER COLUMN email SET NOT NULL;
