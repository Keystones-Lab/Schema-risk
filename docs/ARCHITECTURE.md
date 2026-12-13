# Architecture

## Today (after Phase 1)

Two crates:

```
--schema files ─▶ Catalog (replayed, "existing")
                       │
migration SQL ─▶ sr-postgres::Analyzer ─▶ Analysis ─▶ schema-risk::pg ─▶ MigrationReport
               libpg_query parse          per statement:              │      / FixSuggestion
               session: BEGIN, lock_timeout   locks, rewrites,        ▼
               catalog before each stmt       findings (SR001…)   output.rs · ci.rs · sarif.rs · guard.rs · fix
```

- `crates/sr-postgres`: the analyzer. `sqltype.rs` (type change rules),
  `locks.rs` (lock modes, conflict matrix, `ALTER TABLE` lock per subcommand),
  `rules.rs` (SR000–SR025), `catalog.rs` (schema model), `analyze.rs`.
- `crates/schema-risk`: the CLI. `pg.rs` maps an `Analysis` into the existing
  report and fix types. `analyze`, `ci-report`, `fix` and `guard`
  use the new engine. `explain`, `graph`, `diff` and `guard --scan` (code scanning) still use
  the legacy sqlparser-rs engine (`engine.rs::analyze`) and move in Phase 3.

The level of a migration is its worst finding; nothing is summed.

Correctness is pinned to measurements: `corpus/locks.tsv` (lock + rewrite per
statement) is checked against Postgres by `scripts/check-locks.sh` and against
the analyzer by `crates/sr-postgres/tests/locks_fixture.rs`.

## Target

```
             ┌──────────────── sr-core ─────────────────┐
             │ operation model · scoring · report format │
             └──────────────────▲───────────────────────┘
                                │
     ┌──────────────────────────┼─────────────────────────┐
     │ sr-postgres              │ sr-verify               │
     │ libpg_query parser       │ Docker Postgres sandbox │
     │ schema replay            │ pg_locks, relfilenode,  │
     │ lock table per version   │ timing, blocking        │
     │ rules (single engine)    │                         │
     └──────────────────────────┴─────────────────────────┘
        schema-risk (CLI) · sr-wasm (playground) · sr-mcp · sr-ai (optional)
```

New crates are added under `crates/` as each phase starts. The published crate
name stays `schema-risk`.
