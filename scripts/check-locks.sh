#!/usr/bin/env bash
# Check corpus/locks.tsv against a real Postgres server: for every line, run
# the statement in a rolled-back transaction (scripts/probe.sh) and compare
# the strongest lock on the table and whether the table was rewritten.
#
#   PGHOST=localhost PGUSER=postgres PGPASSWORD=postgres bash scripts/check-locks.sh
#
# Lines whose minimum version is above the server's major version are skipped.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DB=schema_risk_locks

if [ -n "${DATABASE_URL:-}" ] && [ -z "${PGHOST:-}" ]; then
  rest="${DATABASE_URL#*://}"; creds="${rest%%@*}"; hostpart="${rest#*@}"; hostport="${hostpart%%/*}"
  export PGUSER="${creds%%:*}" PGPASSWORD="${creds#*:}" PGHOST="${hostport%%:*}" PGPORT="${hostport##*:}"
fi

major=$(psql -d postgres -XAtc 'SHOW server_version_num' 2>/dev/null) || {
  echo "cannot connect to Postgres (set PGHOST/PGUSER/PGPASSWORD or DATABASE_URL)"; exit 2; }
major=$((major / 10000))
echo "Postgres major version $major"

dropdb --if-exists "$DB" >/dev/null 2>&1
createdb "$DB" && PGDATABASE="$DB" psql -X -q -v ON_ERROR_STOP=1 -f "$ROOT/corpus/setup.sql" >/dev/null || {
  echo "could not load corpus/setup.sql"; exit 2; }

strongest() {  # pick the strongest of a comma-separated list of lock modes
  local best="" rank=-1 i
  local order=(AccessShareLock RowShareLock RowExclusiveLock ShareUpdateExclusiveLock ShareLock ShareRowExclusiveLock ExclusiveLock AccessExclusiveLock)
  IFS=',' read -ra modes <<< "$1"
  for m in "${modes[@]}"; do
    for i in "${!order[@]}"; do
      if [ "${order[$i]}" = "$m" ] && [ "$i" -gt "$rank" ]; then rank=$i; best=$m; fi
    done
  done
  echo "${best:-none}"
}

failures=0; checked=0; skipped=0
while IFS=$'\t' read -r table want_lock want_rewrite min_pg stmt; do
  [ -z "$table" ] || [ "${table:0:1}" = "#" ] && continue
  if [ "$min_pg" -gt "$major" ]; then skipped=$((skipped+1)); continue; fi
  out=$(PGDATABASE="$DB" bash "$ROOT/scripts/probe.sh" "$table" "$stmt" 2>&1 | tail -1)
  got_lock=$(strongest "${out%% *}")
  got_rewrite=no; [ "${out##* }" = "rewrite" ] && got_rewrite=yes
  checked=$((checked+1))
  if [ "$got_lock" = "$want_lock" ] && [ "$got_rewrite" = "$want_rewrite" ]; then
    echo "ok   $table  $stmt"
  else
    echo "FAIL $table  $stmt"
    echo "       expected $want_lock rewrite=$want_rewrite, got: $out"
    failures=$((failures+1))
  fi
done < "$ROOT/corpus/locks.tsv"

dropdb "$DB" >/dev/null 2>&1
echo "$checked checked, $skipped skipped (need a newer Postgres), $failures failed"
[ $failures -eq 0 ]
