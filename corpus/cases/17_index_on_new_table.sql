-- @expect-max: low
-- @status: pass
-- @why: the table was created in this migration, so it is empty: a plain CREATE INDEX is instant.
CREATE TABLE events (id bigint PRIMARY KEY, kind text);
CREATE INDEX events_kind ON events (kind);
