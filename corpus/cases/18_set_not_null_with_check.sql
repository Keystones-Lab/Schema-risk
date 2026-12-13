-- @expect-max: low
-- @status: pass
-- @why: the safe SET NOT NULL pattern. On PG12+ a validated CHECK (col IS NOT NULL) lets SET NOT NULL skip the scan.
SET lock_timeout = '5s';
ALTER TABLE users ADD CONSTRAINT users_email_nn CHECK (email IS NOT NULL) NOT VALID;
ALTER TABLE users VALIDATE CONSTRAINT users_email_nn;
ALTER TABLE users ALTER COLUMN email SET NOT NULL;
ALTER TABLE users DROP CONSTRAINT users_email_nn;
