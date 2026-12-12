-- @expect-max: low
-- @status: pass
-- @why: raising a varchar limit only changes the catalog; no rewrite, no scan (measured).
ALTER TABLE ty ALTER COLUMN v10 TYPE varchar(20);
