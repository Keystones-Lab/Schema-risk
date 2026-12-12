# Architecture

## Today

One crate, `crates/schema-risk` (CLI + library):

```
SQL file ─▶ parser.rs ─▶ engine.rs ───────────▶ output.rs / ci.rs / sarif.rs
          (sqlparser-rs)  (risk scoring)
                       └▶ recommendation.rs ─▶ fix
                          (separate rules: can disagree with engine.rs)
```

Known structural problems (fixed in Phase 1): a generic SQL parser instead of
Postgres's grammar; two rule sets that disagree; no knowledge of the schema
before the migration; scores are summed.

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
