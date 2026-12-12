#!/usr/bin/env bash
# Run every corpus case against a real Postgres server and check that Postgres
# agrees with the case's labels (today: whether the SQL succeeds or is rejected).
#
# Each case gets a fresh database: setup.sql first, then the case.
#
# Usage:
#   PGHOST=localhost PGUSER=postgres PGPASSWORD=postgres bash scripts/check-corpus.sh
#   docker compose run --rm dev bash scripts/check-corpus.sh   # uses the compose postgres
#
# Requires psql, createdb and dropdb on PATH.

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORPUS="$ROOT/corpus"

if [ -n "${DATABASE_URL:-}" ] && [ -z "${PGHOST:-}" ]; then
  # postgres://user:pass@host:port/db  ->  libpq environment variables
  rest="${DATABASE_URL#*://}"
  creds="${rest%%@*}"; hostpart="${rest#*@}"; hostport="${hostpart%%/*}"
  export PGUSER="${creds%%:*}" PGPASSWORD="${creds#*:}"
  export PGHOST="${hostport%%:*}" PGPORT="${hostport##*:}"
fi

server_version=$(psql -d postgres -Atc 'SHOW server_version' 2>/dev/null) || {
  echo "cannot connect to Postgres (set PGHOST/PGUSER/PGPASSWORD or DATABASE_URL)"; exit 2; }
echo "Postgres $server_version"

failures=0
for case in "$CORPUS"/cases/*.sql; do
  name="$(basename "$case" .sql)"
  db="corpus_${name}"
  expects_error=false
  grep -qE '^-- @pg-error:[[:space:]]*true' "$case" && expects_error=true

  dropdb --if-exists "$db" >/dev/null 2>&1
  createdb "$db" || { echo "FAIL $name: createdb"; failures=$((failures+1)); continue; }

  if ! psql -X -q -v ON_ERROR_STOP=1 -d "$db" -f "$CORPUS/setup.sql" >/dev/null 2>&1; then
    echo "FAIL $name: setup.sql did not load"; failures=$((failures+1))
    dropdb "$db"; continue
  fi

  # --single-transaction is NOT used: cases control their own transactions.
  output=$(psql -X -q -v ON_ERROR_STOP=1 -d "$db" -f "$case" 2>&1); status=$?
  dropdb "$db" >/dev/null 2>&1

  if $expects_error; then
    if [ $status -ne 0 ]; then echo "ok   $name (rejected by Postgres, as labelled)"
    else echo "FAIL $name: labelled @pg-error but Postgres accepted it"; failures=$((failures+1)); fi
  else
    if [ $status -eq 0 ]; then echo "ok   $name"
    else echo "FAIL $name: Postgres rejected it:"; echo "$output" | sed 's/^/       /'; failures=$((failures+1)); fi
  fi
done

if [ $failures -ne 0 ]; then echo "$failures case(s) failed"; exit 1; fi
echo "all cases agree with Postgres $server_version"
