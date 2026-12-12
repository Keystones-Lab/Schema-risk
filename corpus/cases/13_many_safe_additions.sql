-- @expect-max: low
-- @status: known-gap
-- @why: twelve metadata-only column additions are safe. Summing scores turns them into a false HIGH.
ALTER TABLE t1 ADD COLUMN c int;
ALTER TABLE t2 ADD COLUMN c int;
ALTER TABLE t3 ADD COLUMN c int;
ALTER TABLE t4 ADD COLUMN c int;
ALTER TABLE t5 ADD COLUMN c int;
ALTER TABLE t6 ADD COLUMN c int;
ALTER TABLE t7 ADD COLUMN c int;
ALTER TABLE t8 ADD COLUMN c int;
ALTER TABLE t9 ADD COLUMN c int;
ALTER TABLE t10 ADD COLUMN c int;
ALTER TABLE t11 ADD COLUMN c int;
ALTER TABLE t12 ADD COLUMN c int;
