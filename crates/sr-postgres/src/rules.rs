//! The rule registry: one entry per kind of finding.
//!
//! Rules are data, not code: the checks live in [`crate::analyze`], which
//! refers to rules by id. Keeping the text here gives one place for the
//! names, explanations and safe patterns that `analyze`, `fix`, CI comments
//! and the docs all print.

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Rule {
    /// Stable id, e.g. `SR001`. Used in config (`rules.disabled`) and output.
    pub id: &'static str,
    /// Short kebab-case name, e.g. `type-change-rewrite`.
    pub name: &'static str,
    /// What Postgres does, in one or two sentences.
    pub why: &'static str,
    /// The safe pattern, as SQL or steps. Empty when there is none.
    pub fix: &'static str,
}

macro_rules! rules {
    ($( $konst:ident = $id:literal, $name:literal, $why:literal, $fix:literal; )*) => {
        $( pub const $konst: &Rule = &Rule { id: $id, name: $name, why: $why, fix: $fix }; )*
        /// Every rule, in id order.
        pub const RULES: &[&Rule] = &[ $( $konst ),* ];
    };
}

rules! {
    PARSE_ERROR = "SR000", "parse-error",
        "Postgres's parser rejected this statement, so it was not analyzed.",
        "";
    TYPE_CHANGE_REWRITE = "SR001", "type-change-rewrite",
        "Changing to a type the old values are not binary-compatible with rewrites every row while holding ACCESS EXCLUSIVE, which blocks all reads and writes.",
        "Add a new column with the new type, backfill it in batches, switch the application to it, then drop the old column.";
    VOLATILE_DEFAULT = "SR002", "volatile-default-rewrite",
        "A volatile default (random(), gen_random_uuid(), clock_timestamp(), nextval()) must be computed per row, so ADD COLUMN rewrites the table. Constant and stable defaults such as now() are stored once and are instant on PG11+.",
        "Add the column with no default, set the default with ALTER COLUMN ... SET DEFAULT, then backfill existing rows in batches.";
    GENERATED_COLUMN_REWRITE = "SR003", "generated-column-rewrite",
        "serial, identity and GENERATED ... STORED columns fill every existing row, which rewrites the table under ACCESS EXCLUSIVE.",
        "Add a plain nullable column, backfill in batches, then attach the sequence or default. On PG18+, GENERATED ... VIRTUAL does not rewrite.";
    NOT_NULL_NO_DEFAULT = "SR004", "not-null-without-default",
        "ADD COLUMN ... NOT NULL without a DEFAULT fails if the table has any rows.",
        "Add the column with a constant DEFAULT (instant on PG11+), or add it nullable, backfill, then enforce NOT NULL.";
    FK_NOT_VALID = "SR005", "foreign-key-without-not-valid",
        "Adding a foreign key checks every row while holding SHARE ROW EXCLUSIVE on both tables, which blocks writes to both.",
        "ALTER TABLE child ADD CONSTRAINT fk ... NOT VALID;\nALTER TABLE child VALIDATE CONSTRAINT fk;  -- takes only SHARE UPDATE EXCLUSIVE";
    CHECK_NOT_VALID = "SR006", "check-without-not-valid",
        "Adding a CHECK constraint scans every row while holding ACCESS EXCLUSIVE.",
        "ALTER TABLE t ADD CONSTRAINT c CHECK (...) NOT VALID;\nALTER TABLE t VALIDATE CONSTRAINT c;  -- takes only SHARE UPDATE EXCLUSIVE";
    UNIQUE_WITHOUT_INDEX = "SR007", "unique-constraint-builds-index",
        "ADD UNIQUE / PRIMARY KEY / EXCLUDE builds an index while holding ACCESS EXCLUSIVE.",
        "CREATE UNIQUE INDEX CONCURRENTLY idx ON t (col);\nALTER TABLE t ADD CONSTRAINT c UNIQUE USING INDEX idx;";
    INDEX_NOT_CONCURRENT = "SR008", "index-without-concurrently",
        "CREATE INDEX without CONCURRENTLY holds a SHARE lock for the whole build, blocking every INSERT, UPDATE and DELETE.",
        "CREATE INDEX CONCURRENTLY ...  (must run outside a transaction block)";
    CONCURRENTLY_IN_TX = "SR009", "concurrently-in-transaction",
        "Postgres refuses CREATE INDEX CONCURRENTLY, DROP INDEX CONCURRENTLY and REINDEX CONCURRENTLY inside a transaction block, so the migration fails.",
        "Run the statement on its own, outside BEGIN/COMMIT. Many migration tools need a per-migration opt-out (Rails: disable_ddl_transaction!, Django: atomic = False, Flyway: executeInTransaction=false).";
    SET_NOT_NULL_SCAN = "SR010", "set-not-null-scans-table",
        "SET NOT NULL scans every row while holding ACCESS EXCLUSIVE.",
        "PG12+: ALTER TABLE t ADD CONSTRAINT c CHECK (col IS NOT NULL) NOT VALID;\nALTER TABLE t VALIDATE CONSTRAINT c;\nALTER TABLE t ALTER COLUMN col SET NOT NULL;  -- uses the validated check, no scan\nALTER TABLE t DROP CONSTRAINT c;";
    UNBATCHED_DML = "SR011", "unbatched-dml",
        "UPDATE or DELETE without WHERE touches every row in one transaction: row locks on the whole table, table bloat and replication lag.",
        "Process rows in batches by primary key range, committing each batch.";
    MISSING_LOCK_TIMEOUT = "SR012", "missing-lock-timeout",
        "This migration takes a lock that blocks writes without setting lock_timeout. If a long transaction holds the table, the migration waits, and every query behind it queues too.",
        "SET lock_timeout = '5s';  -- at the top of the migration, and retry on timeout";
    DROP_TABLE = "SR013", "drop-table",
        "DROP TABLE deletes the table and its data. It cannot be undone without a backup.",
        "Rename the table first and drop it in a later release, once nothing reads it.";
    TRUNCATE = "SR014", "truncate",
        "TRUNCATE deletes every row immediately, under ACCESS EXCLUSIVE. It cannot be undone without a backup.",
        "";
    DROP_COLUMN = "SR015", "drop-column",
        "DROP COLUMN loses the column's data, and application code still reading the column breaks.",
        "Stop reading and writing the column in the application first; drop it in a later release.";
    RENAME = "SR016", "rename",
        "Renaming a table or column breaks every query that still uses the old name.",
        "Add the new name alongside the old one (a view, or a new column kept in sync), move the application over, then remove the old name.";
    DROP_INDEX_NOT_CONCURRENT = "SR017", "drop-index-without-concurrently",
        "DROP INDEX without CONCURRENTLY takes ACCESS EXCLUSIVE on the table.",
        "DROP INDEX CONCURRENTLY ...  (outside a transaction block)";
    TABLE_REWRITE = "SR018", "table-rewrite",
        "VACUUM FULL, CLUSTER, SET LOGGED / UNLOGGED and SET TABLESPACE rewrite the whole table under ACCESS EXCLUSIVE.",
        "Use pg_repack or pg_squeeze for online rewrites.";
    REINDEX_NOT_CONCURRENT = "SR019", "reindex-without-concurrently",
        "REINDEX without CONCURRENTLY blocks writes to the table and reads that use the index.",
        "REINDEX ... CONCURRENTLY  (PG12+, outside a transaction block)";
    DEFAULT_PRE_PG11 = "SR020", "add-column-default-before-pg11",
        "Before PG11, ADD COLUMN with any DEFAULT rewrites the whole table.",
        "Add the column without a default, set the default, then backfill in batches.";
    CASCADE_FK = "SR021", "on-delete-cascade",
        "ON DELETE CASCADE silently deletes child rows when a parent row is deleted.",
        "";
    TYPE_CHANGE_UNKNOWN = "SR022", "type-change-unknown-old-type",
        "The column's current type is unknown, so whether this rewrites the table cannot be decided. Most type changes do.",
        "Pass the existing schema (--schema, or earlier migrations) so the old type is known.";
    UNKNOWN_DEFAULT = "SR023", "default-of-unknown-volatility",
        "The default calls a function whose volatility is unknown. If it is volatile, ADD COLUMN rewrites the table.",
        "Check the function's volatility (\\df+). If it is VOLATILE, see SR002.";
    DROP_SCHEMA = "SR024", "drop-schema-or-database",
        "DROP SCHEMA / DROP DATABASE deletes everything in it.",
        "";
    TIMESTAMPTZ_CHANGE = "SR025", "timestamp-timezone-change",
        "timestamp <-> timestamptz rewrites the table unless the session TimeZone is UTC (PG12+).",
        "SET timezone = 'UTC'; in the same session, or use the add-column-and-backfill pattern.";
}

/// Look a rule up by id (`SR001`) or name (`type-change-rewrite`).
pub fn find(key: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .copied()
        .find(|r| r.id.eq_ignore_ascii_case(key) || r.name.eq_ignore_ascii_case(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_ordered() {
        let ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids, sorted);
    }
}
