//! PostgreSQL table lock modes, what they block, and which one each
//! `ALTER TABLE` sub-command takes.
//!
//! Sources:
//! - Conflict table: PostgreSQL docs, "Explicit Locking", table
//!   "Conflicting Lock Modes".
//! - Lock per sub-command: `AlterTableGetLockLevel` in
//!   `src/backend/commands/tablecmds.c`. Every entry used by a rule is also
//!   listed in `corpus/locks.tsv` and checked against a live server by
//!   `scripts/check-locks.sh`.

use pg_query::protobuf::{AlterTableType, ConstrType};
use pg_query::NodeEnum;
use serde::Serialize;

/// The eight table-level lock modes, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LockMode {
    /// Plain `SELECT`.
    AccessShare,
    /// `SELECT ... FOR UPDATE / FOR SHARE`.
    RowShare,
    /// `INSERT`, `UPDATE`, `DELETE`.
    RowExclusive,
    /// `VACUUM`, `ANALYZE`, `CREATE INDEX CONCURRENTLY`, `VALIDATE CONSTRAINT`.
    ShareUpdateExclusive,
    /// `CREATE INDEX` (without `CONCURRENTLY`).
    Share,
    /// `CREATE TRIGGER`, `ADD FOREIGN KEY`.
    ShareRowExclusive,
    /// `REFRESH MATERIALIZED VIEW CONCURRENTLY`.
    Exclusive,
    /// Most `ALTER TABLE` forms, `DROP`, `TRUNCATE`, `VACUUM FULL`.
    AccessExclusive,
}

impl LockMode {
    pub const ALL: [LockMode; 8] = [
        LockMode::AccessShare,
        LockMode::RowShare,
        LockMode::RowExclusive,
        LockMode::ShareUpdateExclusive,
        LockMode::Share,
        LockMode::ShareRowExclusive,
        LockMode::Exclusive,
        LockMode::AccessExclusive,
    ];

    /// The name Postgres prints in `pg_locks.mode`, e.g. `AccessExclusiveLock`.
    pub fn pg_name(self) -> &'static str {
        match self {
            LockMode::AccessShare => "AccessShareLock",
            LockMode::RowShare => "RowShareLock",
            LockMode::RowExclusive => "RowExclusiveLock",
            LockMode::ShareUpdateExclusive => "ShareUpdateExclusiveLock",
            LockMode::Share => "ShareLock",
            LockMode::ShareRowExclusive => "ShareRowExclusiveLock",
            LockMode::Exclusive => "ExclusiveLock",
            LockMode::AccessExclusive => "AccessExclusiveLock",
        }
    }

    /// The name used in SQL and documentation, e.g. `ACCESS EXCLUSIVE`.
    pub fn sql_name(self) -> &'static str {
        match self {
            LockMode::AccessShare => "ACCESS SHARE",
            LockMode::RowShare => "ROW SHARE",
            LockMode::RowExclusive => "ROW EXCLUSIVE",
            LockMode::ShareUpdateExclusive => "SHARE UPDATE EXCLUSIVE",
            LockMode::Share => "SHARE",
            LockMode::ShareRowExclusive => "SHARE ROW EXCLUSIVE",
            LockMode::Exclusive => "EXCLUSIVE",
            LockMode::AccessExclusive => "ACCESS EXCLUSIVE",
        }
    }

    pub fn from_pg_name(name: &str) -> Option<LockMode> {
        LockMode::ALL.into_iter().find(|m| m.pg_name() == name)
    }

    /// Do two lock modes conflict? Straight from the docs' conflict table.
    pub fn conflicts_with(self, other: LockMode) -> bool {
        use LockMode::*;
        let row: &[LockMode] = match self {
            AccessShare => &[AccessExclusive],
            RowShare => &[Exclusive, AccessExclusive],
            RowExclusive => &[Share, ShareRowExclusive, Exclusive, AccessExclusive],
            ShareUpdateExclusive => &[
                ShareUpdateExclusive,
                Share,
                ShareRowExclusive,
                Exclusive,
                AccessExclusive,
            ],
            Share => &[
                RowExclusive,
                ShareUpdateExclusive,
                ShareRowExclusive,
                Exclusive,
                AccessExclusive,
            ],
            ShareRowExclusive => &[
                RowExclusive,
                ShareUpdateExclusive,
                Share,
                ShareRowExclusive,
                Exclusive,
                AccessExclusive,
            ],
            Exclusive => &[
                RowShare,
                RowExclusive,
                ShareUpdateExclusive,
                Share,
                ShareRowExclusive,
                Exclusive,
                AccessExclusive,
            ],
            AccessExclusive => &LockMode::ALL,
        };
        row.contains(&other)
    }

    /// Blocks plain `SELECT`s. Only ACCESS EXCLUSIVE does.
    pub fn blocks_reads(self) -> bool {
        self.conflicts_with(LockMode::AccessShare)
    }

    /// Blocks `INSERT` / `UPDATE` / `DELETE`.
    pub fn blocks_writes(self) -> bool {
        self.conflicts_with(LockMode::RowExclusive)
    }

    /// One line for reports.
    pub fn impact(self) -> &'static str {
        if self.blocks_reads() {
            "blocks all reads and writes"
        } else if self.blocks_writes() {
            "blocks writes, allows reads"
        } else {
            "allows reads and writes"
        }
    }
}

/// The lock one `ALTER TABLE` sub-command takes on the table it alters.
///
/// The whole statement takes the strongest lock among its sub-commands.
/// Values marked "measured" were observed in `pg_locks` on Postgres 19; the
/// rest follow `AlterTableGetLockLevel`. Anything not listed falls back to
/// ACCESS EXCLUSIVE, which is what Postgres does for unknown cases too.
pub fn alter_table_cmd_lock(subtype: i32, def: Option<&NodeEnum>) -> LockMode {
    use AlterTableType as T;
    let Ok(t) = T::try_from(subtype) else {
        return LockMode::AccessExclusive;
    };
    match t {
        // measured
        T::AtSetStatistics
        | T::AtSetOptions
        | T::AtResetOptions
        | T::AtClusterOn
        | T::AtDropCluster
        | T::AtValidateConstraint
        | T::AtSetRelOptions
        | T::AtResetRelOptions
        | T::AtReplaceRelOptions
        | T::AtDetachPartitionFinalize => LockMode::ShareUpdateExclusive,
        // measured: triggers
        T::AtEnableTrig
        | T::AtEnableAlwaysTrig
        | T::AtEnableReplicaTrig
        | T::AtDisableTrig
        | T::AtEnableTrigAll
        | T::AtDisableTrigAll
        | T::AtEnableTrigUser
        | T::AtDisableTrigUser => LockMode::ShareRowExclusive,
        // measured: a foreign key takes SHARE ROW EXCLUSIVE; every other
        // constraint (CHECK, UNIQUE, PRIMARY KEY, EXCLUDE) ACCESS EXCLUSIVE.
        T::AtAddConstraint | T::AtReAddConstraint => match def {
            Some(NodeEnum::Constraint(c)) if c.contype == ConstrType::ConstrForeign as i32 => {
                LockMode::ShareRowExclusive
            }
            _ => LockMode::AccessExclusive,
        },
        // measured: ADD COLUMN, DROP COLUMN, ALTER TYPE, SET/DROP NOT NULL,
        // SET/DROP DEFAULT, SET STORAGE, ALTER CONSTRAINT, USING INDEX,
        // OWNER TO, REPLICA IDENTITY, ROW LEVEL SECURITY, SET LOGGED/UNLOGGED
        _ => LockMode::AccessExclusive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_access_exclusive_blocks_reads() {
        let blockers: Vec<_> = LockMode::ALL
            .into_iter()
            .filter(|m| m.blocks_reads())
            .collect();
        assert_eq!(blockers, [LockMode::AccessExclusive]);
    }

    #[test]
    fn write_blockers_match_the_docs() {
        let blockers: Vec<_> = LockMode::ALL
            .into_iter()
            .filter(|m| m.blocks_writes())
            .collect();
        assert_eq!(
            blockers,
            [
                LockMode::Share,
                LockMode::ShareRowExclusive,
                LockMode::Exclusive,
                LockMode::AccessExclusive
            ]
        );
    }

    #[test]
    fn conflict_table_is_symmetric() {
        for a in LockMode::ALL {
            for b in LockMode::ALL {
                assert_eq!(a.conflicts_with(b), b.conflicts_with(a), "{a:?} vs {b:?}");
            }
        }
    }
}
