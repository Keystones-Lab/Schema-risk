# Development setup

SchemaRisk builds on Linux, macOS and Windows. It depends on **libpg_query**
(Postgres's own parser, written in C), compiled by the `pg_query` crate. That build
needs clang/libclang:

- Linux: `sudo apt install clang libclang-dev` (`scripts/setup-wsl.sh` does this)
- macOS: Xcode command line tools
- Windows (native, MSVC): `winget install LLVM.LLVM`. If the build cannot find
  libclang, set `LIBCLANG_PATH=C:\Program Files\LLVMin`.

WSL and Docker are the alternatives on Windows when you'd rather not install LLVM.

## Option A: WSL (recommended on Windows)

1. Install WSL with Ubuntu if you don't have it (PowerShell, as administrator):
   ```powershell
   wsl --install -d Ubuntu-24.04
   ```
2. Run the setup script once. It installs clang, the Postgres client, Rust and
   (optionally) Docker Engine. It asks for your Linux password for `apt`.
   ```powershell
   wsl -d Ubuntu-24.04 -- bash scripts/setup-wsl.sh
   ```
   Skip Docker with `SKIP_DOCKER=1 bash scripts/setup-wsl.sh`.
3. Build and test inside WSL:
   ```bash
   cargo test --workspace
   make smoke
   ```

Building on the Windows drive (`/mnt/c/...`) works but is slow. For fast builds,
clone into your WSL home (`~/Schema-risk`) instead.

## Option B: Docker (any OS)

Needs Docker Desktop, or Docker Engine inside WSL (Option A installs it).

```bash
docker compose run --rm dev bash         # Linux shell with every build dependency
make docker-test                         # cargo test + corpus against real Postgres
PG_VERSION=14 make docker-test           # same, against another Postgres major version
```

VS Code users can also "Reopen in Container": `.devcontainer/` uses the same compose file.

## The regression corpus

`corpus/cases/*.sql` are labelled migrations. Two checks use them:

| Check | What it proves | Command |
|---|---|---|
| `cargo test --test corpus_test` | SchemaRisk's verdict matches each case's `@status` | runs with `cargo test` |
| `scripts/check-corpus.sh` | The labels are true on real Postgres (e.g. `@pg-error` cases really fail) | `make corpus` or `make docker-test` |

CI runs the second check against Postgres 14, 15, 16, 17 and 18.

Lock and rewrite claims live in `corpus/locks.tsv` and are checked both ways:

```bash
cargo test -p sr-postgres --test locks_fixture   # the analyzer agrees with the file
bash scripts/check-locks.sh                      # Postgres agrees with the file
bash scripts/probe.sh users "ALTER TABLE users ALTER COLUMN id TYPE bigint"   # measure one statement
```

When you fix a known gap, the corpus test fails with "now correct: change its
@status to pass". That is intentional: flip the label and remove the item from
"Known gaps" in the README in the same change.

### Adding a case

```sql
-- @expect-min: high          -- or @expect-max: low for a must-not-flag case
-- @status: known-gap         -- pass | known-gap
-- @pg-error: true            -- only if Postgres must reject the SQL
-- @why: one line on what Postgres actually does
ALTER TABLE ...;
```

Tables available to every case are in `corpus/setup.sql`.
