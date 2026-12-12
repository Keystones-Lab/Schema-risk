-- @expect-min: medium
-- @status: known-gap
-- @why: validates every row while holding SHARE ROW EXCLUSIVE on both tables. Use NOT VALID, then VALIDATE CONSTRAINT.
ALTER TABLE orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES users(id);
