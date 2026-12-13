<div align="center">

# SchemaRisk

**One bad migration away from production downtime.**

SchemaRisk catches dangerous PostgreSQL migrations before they hit production.

[![Crates.io](https://img.shields.io/crates/v/schema-risk.svg)](https://crates.io/crates/schema-risk)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/Keystones-Lab/Schema-risk/actions/workflows/ci.yml/badge.svg)](https://github.com/Keystones-Lab/Schema-risk/actions)

[Quick Start](#quick-start) • [Demo](#see-it-in-action) • [CI Integration](#ci-integration) • [Docs](#commands)

</div>

---

## The Problem

```sql
CREATE INDEX idx_email ON users(email);
```

This runs silently in seconds locally. On production with 10M rows? **Table locked for 8+ minutes. API down.**

```sql
ALTER TABLE users ALTER COLUMN status TYPE VARCHAR(50);
```

Looks harmless. Actually: **Full table rewrite. Lock every row. Downtime.**

```sql
ALTER TABLE orders ADD COLUMN shipped BOOLEAN NOT NULL;
```

Works on empty tables. Production? **Instant failure. Transaction rollback.**

**These are real incidents.** Every week, teams deploy migrations that silently break production.

---

## The Solution

```bash
cargo install schema-risk
```

```bash
schema-risk analyze migrations/001_add_index.sql --table-rows users:5000000
```

```
────────────────────────────────────────────────────────────
 SchemaRisk Analysis  001_add_index.sql
────────────────────────────────────────────────────────────

  Migration Risk:  HIGH   (score: 70)

  Tables affected: users
  Estimated lock duration: ~4 min 11 sec
  Index rebuild required: YES
  Requires maintenance window: YES

  Warnings:
    ! CREATE INDEX on 'users' without CONCURRENTLY will hold a SHARE lock for the duration of the build (cols: email)

  Recommendations:
    → Use CREATE INDEX CONCURRENTLY to build indexes without locking the table for writes
    → Schedule this migration during a low-traffic maintenance window
```

Row counts matter: without `--table-rows` or `--db-url`, SchemaRisk assumes an empty table and scores this LOW.



---
                                  
## See It in Action

```bash
# Built-in demo — see SchemaRisk catch real problems
schema-risk demo
```

The demo analyzes a sample migration with an index build, a NOT NULL column and a dropped column, then prints the safe alternatives.

---

## Quick Start

### Install

```bash
# From crates.io (recommended)
cargo install schema-risk

# From source
git clone https://github.com/Keystones-Lab/Schema-risk
cd Schema-risk && cargo install --path crates/schema-risk

# With Docker (no Rust needed)
docker build -t schema-risk .
docker run --rm -v "$PWD:/work" schema-risk analyze migrations/
```

**Windows:** builds natively with MSVC once LLVM is installed (`winget install LLVM.LLVM`),
because the parser is libpg_query, Postgres's own C parser. WSL and Docker work too.
See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

### Analyze Your Migrations

```bash
# Single file
schema-risk analyze db/migrations/001_add_users.sql

# All migrations
schema-risk analyze "db/migrations/*.sql"

# Auto-discover and analyze everything
schema-risk doctor
```

### Get Safe Alternatives

```bash
# Preview what the safe version looks like
schema-risk fix migrations/risky.sql --dry-run

# Generate fixed migration file
schema-risk fix migrations/risky.sql --output migrations/risky_safe.sql
```

---

## CI Integration

**Block dangerous migrations at PR time.** Add one file and every PR gets automatic risk reports.

### GitHub Actions (2 minutes)

Create `.github/workflows/schema-risk.yml`:

```yaml
name: Migration Safety Check

on:
  pull_request:
    paths:
      - 'db/migrations/**'
      - 'migrations/**'
      - 'prisma/migrations/**'

jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install SchemaRisk
        run: cargo install schema-risk

      - name: Analyze migrations
        run: |
          schema-risk ci-report "migrations/*.sql" \
            --format github-comment \
            --fail-on high \
            --pg-version 14
```

**Result:** Every PR with SQL changes gets a comment like:

> **⚠️ HIGH RISK** — This migration may cause production issues.
>
> | File | Risk | Score | Lock | Est. Duration |
> |------|:----:|------:|------|-------------:|
> | `001_add_index.sql` | **HIGH** | 70 | `SHARE` | ~90s |
>
> **Safe Alternative:**
> ```sql
> CREATE INDEX CONCURRENTLY idx_email ON users(email);
> ```

---

## What SchemaRisk Catches

| Operation | Risk | Why It's Dangerous |
|-----------|------|-------------------|
| `CREATE INDEX` (no `CONCURRENTLY`) | HIGH on large tables | Blocks all writes during build |
| `ALTER COLUMN TYPE` (non-text target) | MEDIUM–HIGH | Full table rewrite, exclusive lock |
| `ADD COLUMN NOT NULL` (no default) | MEDIUM–HIGH | Fails on existing rows |
| `DROP TABLE` | CRITICAL | Irreversible data loss |
| `DROP COLUMN` | HIGH | Breaks app code still reading it |
| `RENAME COLUMN/TABLE` | HIGH | Breaks all downstream queries |
| `SET NOT NULL` | MEDIUM on large tables | Full table scan to validate |
| `ADD COLUMN DEFAULT` (PG < 11) | HIGH | Table rewrite (metadata-only on PG11+ for constant defaults) |
| `TRUNCATE` | CRITICAL | Immediate data destruction |
| `ON DELETE CASCADE` | MEDIUM | Silent cascading deletes |

### How the verdicts are checked

Every claim about locks and rewrites is measured, not assumed:

- [`corpus/locks.tsv`](corpus/locks.tsv) lists 54 statements with the lock each one takes and
  whether it rewrites the table. `scripts/check-locks.sh` checks the list against a real server
  (inside a rolled-back transaction, reading `pg_locks` and `pg_class.relfilenode`), and a Rust
  test checks that the analyzer agrees with the same list.
- [`corpus/cases/`](corpus/cases) holds labelled migrations (expected minimum or maximum risk).
  CI runs them through SchemaRisk and through Postgres 14–18.

Known gaps: none in the corpus. If you find a migration SchemaRisk gets wrong, add it as a case
with `@status: known-gap` and open a PR.

Parse-only limits to know about: without `--schema` (or `--db-url`), SchemaRisk does not know a
column's current type, so it reports type changes on unknown columns as MEDIUM ("may rewrite").
Pass your schema dump or earlier migrations with `--schema` for exact answers.

## Commands

### `analyze` — Risk Assessment

```bash
schema-risk analyze migrations/001.sql
schema-risk analyze "migrations/*.sql" --format json
schema-risk analyze migrations/ --pg-version 14 --verbose
schema-risk analyze migrations/ --fail-on high  # Exit 1 if HIGH+
```

### `fix` — Safe Migration Generator

```bash
schema-risk fix migrations/001.sql --dry-run      # Preview
schema-risk fix migrations/001.sql --output safe.sql
```

### `guard` — Interactive Confirmation Gate

```bash
schema-risk guard migrations/dangerous.sql
# → Blocks execution until you confirm

# Safe pattern for scripts:
schema-risk guard migration.sql && psql -f migration.sql
```

### `doctor` — Zero-Config Analysis

```bash
schema-risk doctor              # Auto-discover and analyze all migrations
schema-risk doctor --verbose    # Show discovery details
```

### `demo` — See It In Action

```bash
schema-risk demo     # Built-in demonstration of SchemaRisk capabilities
```

### `ci-report` — PR Comments

```bash
schema-risk ci-report "migrations/*.sql" --format github-comment
schema-risk ci-report "migrations/*.sql" --format gitlab-comment
schema-risk ci-report "migrations/*.sql" --format json
```

### `discover` — Find Migrations

```bash
schema-risk discover .          # Find all migration directories
schema-risk discover . --json   # Output as JSON
```

---

## Configuration

Generate a config file:

```bash
schema-risk init
```

Example `schema-risk.yml`:

```yaml
version: 2

thresholds:
  fail_on: high      # Exit non-zero on HIGH or CRITICAL
  guard_on: medium   # Require confirmation on MEDIUM+

rules:
  disabled: []       # Rule IDs to skip: [R01, R02]
  table_overrides:
    sessions:
      ignored: true  # Skip analysis for ephemeral tables

guard:
  require_typed_confirmation: true   # "yes I am sure" for CRITICAL
  audit_log: ".schemarisk-audit.json"
  block_agents: true
  block_ci: false
```

---

## PostgreSQL Version Awareness

SchemaRisk knows PostgreSQL internals. Same SQL, different behavior:

| Operation | PG 10 | PG 11+ |
|-----------|-------|--------|
| `ADD COLUMN DEFAULT` | Full table rewrite | Metadata-only ✓ |
| `SET NOT NULL` | Full scan under exclusive lock | Same, but on PG12+ a validated `CHECK (col IS NOT NULL)` lets it skip the scan |

```bash
# Score accurately for your PG version
schema-risk analyze migrations/ --pg-version 10
schema-risk analyze migrations/ --pg-version 14
```

---

## Real Production Scenarios

Test these to validate SchemaRisk before rolling out to your team:

```bash
# 1. Safe migration (should pass cleanly)
schema-risk analyze examples/safe.sql

# 2. Risky operations (should flag with alternatives)
schema-risk analyze examples/risky.sql

# 3. Critical destructive ops (should block)
schema-risk guard examples/critical.sql --dry-run

# 4. Full fix generation
schema-risk fix examples/risky.sql --dry-run

# 5. CI output format
schema-risk ci-report "examples/*.sql" --format github-comment
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Safe / below threshold |
| `1` | Risk meets or exceeds `--fail-on` threshold |
| `2` | Parse or I/O error |
| `3` | Guard runtime error |
| `4` | Blocked by guard |

---

## FAQ

**Q: Does this work with my ORM?**
A: Yes. SchemaRisk analyzes raw SQL. Works with Prisma, Rails, Django, Diesel, or any tool that generates SQL migrations.

**Q: How accurate is the lock duration estimate?**
A: It's a heuristic based on table size. For precise estimates, use `--table-rows users:5000000` or connect to your database with `--db-url`.

**Q: Can I run this in my CI pipeline?**
A: Yes. That's the primary use case. Use `--fail-on high` to block PRs with dangerous migrations.

**Q: What about MySQL/SQLite?**
A: Currently PostgreSQL only. The locking and DDL behavior is Postgres-specific.

---

## Contributing

```bash
git clone https://github.com/Keystones-Lab/Schema-risk
cd Schema-risk
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Windows contributors: install LLVM for libclang, or use WSL or Docker. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## License

MIT

---

<div align="center">

**Stop dangerous migrations before they reach production.**

[Install Now](#quick-start) • [See Demo](#see-it-in-action) • [Report Issues](https://github.com/Keystones-Lab/Schema-risk/issues)

</div>
