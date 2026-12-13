# Roadmap

Goal: the reference tool for safe database schema changes, where every claim
traces back to Postgres itself.

**Principle: Postgres decides what is safe. AI only explains and suggests.**

| Phase | Scope | Done when |
|---|---|---|
| **0. Reset** *(done)* | Cargo workspace; WSL + Docker dev environment; honest README; labelled regression corpus checked against Postgres 14–18 in CI | CI green, README makes no false claims |
| **1. Postgres foundation** *(done: 20 corpus cases, 54 measured lock lines, 0 known gaps)* | `pg_query` (libpg_query) parser; schema replay from earlier migrations or `pg_dump --schema-only`; transaction and `lock_timeout` tracking; lock table built from Postgres's `AlterTableGetLockLevel` (`src/backend/commands/tablecmds.c`) per version; one rule engine for `analyze` and `fix`; worst-operation scoring; ~25 rules | Zero known gaps in the corpus |
| **2. Verify mode** | `schema-risk verify`: runs the migration in Docker Postgres with generated data and records locks (`pg_locks`), rewrites (`relfilenode` changes), timing and blocking. CI checks every static rule against it | Static rules and real Postgres agree 100% on the corpus |
| **3. Effortless use** | npm / pipx / brew / Docker / one-line GitHub Action; ORM auto-detection; `schema-risk explain`; docs site with a page per rule; browser playground (WebAssembly) | First report in under 60 seconds with no Rust installed |
| **4. Real environments** | Prisma / Drizzle / Rails / Django hooks; Neon and Supabase branching for verify on real data; live checks (row counts, long transactions, replication lag); GitHub App | |
| **5. AI layer** | Optional, pluggable (OpenAI-compatible API: local Nemotron via Ollama / vLLM / NIM, or cloud). Generate → verify → retry loop; MCP server; NeMo Guardrails integration for AI coding agents | |
| **6. Standard** | Public benchmark with measured results; open report format; MySQL adapter; compliance features | |

Other databases: Supabase, Neon, RDS, Aurora and AlloyDB are Postgres and are
covered by the Postgres adapter. CockroachDB and YugabyteDB need their own lock
rules. MySQL needs its own adapter. MongoDB and Convex are out of scope for now.
