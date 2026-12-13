#!/usr/bin/env bash
# Ask real Postgres what one statement does to a table: which lock it takes and
# whether it rewrites the table. Everything runs in one transaction that is
# rolled back, so the database is unchanged afterwards.
#
#   bash scripts/probe.sh <table> "<sql statement>"
#
# Prints: <lock mode on the table>  <rewrite|no-rewrite>
# Needs a database prepared with corpus/setup.sql plus some rows
# (scripts/check-locks.sh does that). Connection: PG* environment variables.
set -euo pipefail
table="$1"; stmt="$2"
psql -X -q -At -v ON_ERROR_STOP=1 <<SQL
BEGIN;
CREATE TEMP TABLE _probe_before AS
  SELECT relfilenode FROM pg_class WHERE oid = '$table'::regclass;
$stmt;
SELECT
  coalesce((SELECT string_agg(mode, ',' ORDER BY mode) FROM pg_locks
            WHERE locktype = 'relation' AND relation = '$table'::regclass
              AND pid = pg_backend_pid() AND granted), 'none')
  || ' ' ||
  CASE WHEN (SELECT relfilenode FROM pg_class WHERE oid = '$table'::regclass)
            = (SELECT relfilenode FROM _probe_before)
       THEN 'no-rewrite' ELSE 'rewrite' END;
ROLLBACK;
SQL
