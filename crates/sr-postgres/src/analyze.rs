//! The analyzer: walks a migration statement by statement and reports, for
//! each one, the locks it takes, the tables it rewrites, and the rule
//! findings that follow.
//!
//! Order of work per statement:
//! 1. parse it with libpg_query;
//! 2. evaluate it against the catalog *as it was before the statement*;
//! 3. update the session (transaction, `lock_timeout`) and the catalog.

use crate::catalog::{object_names, rel_name, Catalog};
use crate::locks::{alter_table_cmd_lock, LockMode};
use crate::rules::{self, Rule};
use crate::sqltype::{type_change, SqlType, TypeChange};
use pg_query::protobuf::{
    AlterTableType, ConstrType, ObjectType, TransactionStmtKind, VariableSetKind,
};
use pg_query::NodeEnum;
use serde::Serialize;
use std::collections::HashMap;

/// Risk level of one finding, and of a whole migration (its worst finding).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Level {
    Low,
    Medium,
    High,
    Critical,
}

/// Inputs that change the verdict but are not in the SQL.
#[derive(Debug, Clone)]
pub struct Options {
    /// Target PostgreSQL major version.
    pub pg_version: u32,
    /// Estimated rows per table, from `--table-rows` or a live database.
    pub row_counts: HashMap<String, u64>,
    /// The migration tool wraps each file in a transaction (Flyway, Django,
    /// Rails by default), so `CONCURRENTLY` fails even without `BEGIN`.
    pub assume_transaction: bool,
    /// Rule ids or names to skip.
    pub disabled_rules: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            pg_version: 16,
            row_counts: HashMap::new(),
            assume_transaction: false,
            disabled_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub rule_name: &'static str,
    pub level: Level,
    pub table: Option<String>,
    /// What this statement does, specifically.
    pub message: String,
    /// What Postgres does in general (from the rule).
    pub why: &'static str,
    /// The safe pattern (from the rule). Empty when there is none.
    pub fix: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TableLock {
    pub table: String,
    pub mode: LockMode,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatementReport {
    /// 1-based line where the statement starts.
    pub line: usize,
    /// The statement text, without leading comments.
    pub sql: String,
    /// Strongest lock taken on each table.
    pub locks: Vec<TableLock>,
    /// Tables whose storage is rewritten (new `relfilenode`).
    pub rewrites: Vec<String>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub statements: Vec<StatementReport>,
    /// The worst finding's level; `Low` when there are none.
    pub level: Level,
}

impl Analysis {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.statements.iter().flat_map(|s| s.findings.iter())
    }
}

#[derive(Debug, Default)]
struct Session {
    in_transaction: bool,
    lock_timeout_set: bool,
    lock_timeout_warned: bool,
}

pub struct Analyzer {
    pub catalog: Catalog,
    pub opts: Options,
}

/// One parsed statement and where it sits in the file.
struct Parsed {
    line: usize,
    sql: String,
    node: Result<NodeEnum, String>,
}

impl Analyzer {
    pub fn new(opts: Options) -> Self {
        Analyzer {
            catalog: Catalog::default(),
            opts,
        }
    }

    /// Replay SQL as the existing schema: tables it creates count as deployed
    /// (they may hold data). Statements that fail to parse are skipped.
    pub fn load_schema(&mut self, sql: &str) -> Result<(), String> {
        for p in parse_statements(sql) {
            if let Ok(node) = p.node {
                self.catalog.apply(&node, false);
            }
        }
        Ok(())
    }

    /// Analyze one migration file. Afterwards the catalog holds the schema as
    /// the file leaves it, so a following file is analyzed in context.
    pub fn analyze(&mut self, sql: &str) -> Result<Analysis, String> {
        let mut session = Session {
            in_transaction: self.opts.assume_transaction,
            ..Session::default()
        };
        let mut statements = Vec::new();
        for p in parse_statements(sql) {
            let mut report = StatementReport {
                line: p.line,
                sql: p.sql,
                locks: Vec::new(),
                rewrites: Vec::new(),
                findings: Vec::new(),
            };
            match &p.node {
                Ok(node) => {
                    self.statement(node, &mut session, &mut report);
                    self.lock_timeout_check(&mut session, &mut report);
                    self.catalog.apply(node, true);
                }
                Err(msg) => self.push(
                    &mut report,
                    rules::PARSE_ERROR,
                    Level::Medium,
                    None,
                    format!("Could not parse: {msg}"),
                ),
            }
            statements.push(report);
        }
        self.catalog.settle();
        let level = statements
            .iter()
            .flat_map(|s| s.findings.iter().map(|f| f.level))
            .max()
            .unwrap_or(Level::Low);
        Ok(Analysis { statements, level })
    }

    // ── per statement ──────────────────────────────────────────────────────

    fn statement(&self, node: &NodeEnum, s: &mut Session, r: &mut StatementReport) {
        match node {
            NodeEnum::TransactionStmt(t) => {
                let kind = TransactionStmtKind::try_from(t.kind).ok();
                match kind {
                    Some(
                        TransactionStmtKind::TransStmtBegin | TransactionStmtKind::TransStmtStart,
                    ) => s.in_transaction = true,
                    Some(
                        TransactionStmtKind::TransStmtCommit
                        | TransactionStmtKind::TransStmtRollback,
                    ) => s.in_transaction = self.opts.assume_transaction,
                    _ => {}
                }
            }
            NodeEnum::VariableSetStmt(v) => {
                let kind = VariableSetKind::try_from(v.kind).ok();
                if v.name == "lock_timeout" {
                    s.lock_timeout_set = match kind {
                        Some(VariableSetKind::VarSetValue) => !v.args.iter().any(is_zero),
                        _ => false,
                    };
                } else if kind == Some(VariableSetKind::VarResetAll) {
                    s.lock_timeout_set = false;
                }
            }
            NodeEnum::AlterTableStmt(a) => self.alter_table(a, r),
            NodeEnum::IndexStmt(i) => self.create_index(i, s, r),
            NodeEnum::DropStmt(d) => self.drop(d, s, r),
            NodeEnum::DropdbStmt(d) => self.push(
                r,
                rules::DROP_SCHEMA,
                Level::Critical,
                None,
                format!("DROP DATABASE {} deletes the whole database.", d.dbname),
            ),
            NodeEnum::TruncateStmt(t) => {
                for rel in t.relations.iter().filter_map(range_var) {
                    let table = rel_name(rel);
                    lock(r, &table, LockMode::AccessExclusive);
                    r.rewrites.push(table.clone());
                    let level = self.destructive_level(Level::Critical, &table);
                    self.push(
                        r,
                        rules::TRUNCATE,
                        level,
                        Some(&table),
                        format!("TRUNCATE {table} deletes every row."),
                    );
                }
            }
            NodeEnum::RenameStmt(rn) => {
                let Some(rel) = &rn.relation else { return };
                let table = rel_name(rel);
                let what = if rn.rename_type == ObjectType::ObjectTable as i32 {
                    format!("table {table} to {}", rn.newname)
                } else if rn.rename_type == ObjectType::ObjectColumn as i32 {
                    format!("column {table}.{} to {}", rn.subname, rn.newname)
                } else {
                    return; // renaming an index, constraint, etc.: no rule
                };
                lock(r, &table, LockMode::AccessExclusive);
                let level = self.destructive_level(Level::High, &table);
                self.push(
                    r,
                    rules::RENAME,
                    level,
                    Some(&table),
                    format!("Renames {what}."),
                );
            }
            NodeEnum::UpdateStmt(u) => {
                if let Some(rel) = &u.relation {
                    let table = rel_name(rel);
                    lock(r, &table, LockMode::RowExclusive);
                    if u.where_clause.is_none() {
                        let level = self.lock_level(Level::Medium, &table);
                        self.push(r, rules::UNBATCHED_DML, level, Some(&table), format!("UPDATE {table} without WHERE updates every row in one transaction."));
                    }
                }
            }
            NodeEnum::DeleteStmt(d) => {
                if let Some(rel) = &d.relation {
                    let table = rel_name(rel);
                    lock(r, &table, LockMode::RowExclusive);
                    if d.where_clause.is_none() {
                        let level = self.lock_level(Level::Medium, &table);
                        self.push(r, rules::UNBATCHED_DML, level, Some(&table), format!("DELETE FROM {table} without WHERE deletes every row in one transaction."));
                    }
                }
            }
            NodeEnum::ReindexStmt(x) => {
                let concurrently = x.params.iter().any(|p| def_name(p) == Some("concurrently"));
                let table = match &x.relation {
                    Some(rel)
                        if x.kind
                            == pg_query::protobuf::ReindexObjectType::ReindexObjectTable as i32 =>
                    {
                        Some(rel_name(rel))
                    }
                    Some(rel) => self.catalog.indexes.get(&rel_name(rel)).cloned(),
                    None => None,
                };
                if concurrently {
                    if s.in_transaction {
                        self.push(
                            r,
                            rules::CONCURRENTLY_IN_TX,
                            Level::High,
                            table.as_deref(),
                            "REINDEX CONCURRENTLY inside a transaction block fails.".into(),
                        );
                    }
                    if let Some(t) = &table {
                        lock(r, t, LockMode::ShareUpdateExclusive);
                    }
                } else {
                    let level = table
                        .as_deref()
                        .map(|t| self.lock_level(Level::Medium, t))
                        .unwrap_or(Level::Medium);
                    if let Some(t) = &table {
                        lock(r, t, LockMode::Share);
                    }
                    self.push(
                        r,
                        rules::REINDEX_NOT_CONCURRENT,
                        level,
                        table.as_deref(),
                        "REINDEX without CONCURRENTLY blocks writes while it rebuilds.".into(),
                    );
                }
            }
            NodeEnum::ClusterStmt(c) => {
                if let Some(rel) = &c.relation {
                    let table = rel_name(rel);
                    self.rewrite_statement(
                        r,
                        &table,
                        format!("CLUSTER rewrites {table} in index order."),
                    );
                }
            }
            NodeEnum::VacuumStmt(v) => {
                let full = v.is_vacuumcmd && v.options.iter().any(|o| def_name(o) == Some("full"));
                if full {
                    for rel in &v.rels {
                        if let Some(NodeEnum::VacuumRelation(vr)) = &rel.node {
                            if let Some(rv) = &vr.relation {
                                let table = rel_name(rv);
                                self.rewrite_statement(
                                    r,
                                    &table,
                                    format!("VACUUM FULL rewrites {table}."),
                                );
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn alter_table(&self, a: &pg_query::protobuf::AlterTableStmt, r: &mut StatementReport) {
        let Some(rel) = &a.relation else { return };
        // ALTER INDEX / ALTER SEQUENCE / ALTER VIEW share this node.
        if a.objtype != ObjectType::ObjectTable as i32 {
            return;
        }
        let table = rel_name(rel);
        let known = self.catalog.table(&table);
        let mut strongest = LockMode::AccessShare;
        let mut rewrite = false;

        for cmd in &a.cmds {
            let Some(NodeEnum::AlterTableCmd(cmd)) = &cmd.node else {
                continue;
            };
            let def = cmd.def.as_ref().and_then(|d| d.node.as_ref());
            let Ok(subtype) = AlterTableType::try_from(cmd.subtype) else {
                continue;
            };
            let mut mode = alter_table_cmd_lock(cmd.subtype, def);

            match subtype {
                AlterTableType::AtAddColumn => {
                    if let Some(NodeEnum::ColumnDef(cd)) = def {
                        rewrite |= self.add_column(&table, cd, r);
                    }
                }
                AlterTableType::AtAlterColumnType => {
                    if let Some(NodeEnum::ColumnDef(cd)) = def {
                        rewrite |= self.alter_type(&table, &cmd.name, cd, r);
                    }
                }
                AlterTableType::AtSetNotNull => {
                    let has_check =
                        known.is_some_and(|t| t.has_validated_not_null_check(&cmd.name));
                    if !(has_check && self.opts.pg_version >= 12) {
                        let level = self.lock_level(Level::Medium, &table);
                        self.push(r, rules::SET_NOT_NULL_SCAN, level, Some(&table), format!("SET NOT NULL on {table}.{} scans the whole table under ACCESS EXCLUSIVE.", cmd.name));
                    }
                }
                AlterTableType::AtAddConstraint => {
                    if let Some(NodeEnum::Constraint(k)) = def {
                        self.add_constraint(&table, k, r);
                    }
                }
                AlterTableType::AtDropColumn => {
                    let level = self.destructive_level(Level::High, &table);
                    self.push(
                        r,
                        rules::DROP_COLUMN,
                        level,
                        Some(&table),
                        format!("Drops column {table}.{}.", cmd.name),
                    );
                }
                AlterTableType::AtSetLogged
                | AlterTableType::AtSetUnLogged
                | AlterTableType::AtSetTableSpace
                | AlterTableType::AtSetAccessMethod => {
                    rewrite = true;
                    let level = self.lock_level(Level::High, &table);
                    self.push(
                        r,
                        rules::TABLE_REWRITE,
                        level,
                        Some(&table),
                        format!("This ALTER TABLE rewrites {table} under ACCESS EXCLUSIVE."),
                    );
                }
                // The parent takes SHARE UPDATE EXCLUSIVE (PG12+); the
                // partition being attached takes ACCESS EXCLUSIVE.
                AlterTableType::AtAttachPartition if self.opts.pg_version >= 12 => {
                    mode = LockMode::ShareUpdateExclusive;
                }
                _ => {}
            }
            strongest = strongest.max(mode);
        }
        lock(r, &table, strongest);
        if rewrite {
            r.rewrites.push(table);
        }
    }

    /// Returns true when the new column rewrites the table.
    fn add_column(
        &self,
        table: &str,
        cd: &pg_query::protobuf::ColumnDef,
        r: &mut StatementReport,
    ) -> bool {
        let ty = cd.type_name.as_ref().map(SqlType::from_type_name);
        let mut default = cd.raw_default.as_deref().and_then(|d| d.node.as_ref());
        let mut identity = false;
        let mut generated_stored = false;
        let mut not_null = cd.is_not_null;
        for k in &cd.constraints {
            let Some(NodeEnum::Constraint(k)) = &k.node else {
                continue;
            };
            match ConstrType::try_from(k.contype) {
                Ok(ConstrType::ConstrDefault) => {
                    default = k.raw_expr.as_deref().and_then(|e| e.node.as_ref())
                }
                Ok(ConstrType::ConstrIdentity) => identity = true,
                // generated_kind: "s" stored, "v" virtual (PG18). Before PG18 only stored exists.
                Ok(ConstrType::ConstrGenerated) => generated_stored = k.generated_kind != "v",
                Ok(ConstrType::ConstrNotnull | ConstrType::ConstrPrimary) => not_null = true,
                _ => {}
            }
        }
        let serial = ty.as_ref().is_some_and(SqlType::is_serial);
        let col = &cd.colname;

        if serial || identity || generated_stored {
            let what = if serial {
                "a serial column"
            } else if identity {
                "an identity column"
            } else {
                "a GENERATED ... STORED column"
            };
            let level = self.lock_level(Level::High, table);
            self.push(
                r,
                rules::GENERATED_COLUMN_REWRITE,
                level,
                Some(table),
                format!("Adding {what} {table}.{col} fills every existing row: table rewrite."),
            );
            return true;
        }

        let mut rewrite = false;
        if let Some(expr) = default {
            if self.opts.pg_version < 11 {
                rewrite = true;
                let level = self.lock_level(Level::High, table);
                self.push(
                    r,
                    rules::DEFAULT_PRE_PG11,
                    level,
                    Some(table),
                    format!(
                        "On PG{}, ADD COLUMN {col} with a DEFAULT rewrites {table}.",
                        self.opts.pg_version
                    ),
                );
            } else {
                match volatility(expr) {
                    Volatility::Volatile(f) => {
                        rewrite = true;
                        let level = self.lock_level(Level::High, table);
                        self.push(r, rules::VOLATILE_DEFAULT, level, Some(table), format!("DEFAULT {f}() is volatile, so adding {table}.{col} rewrites the table."));
                    }
                    Volatility::Unknown(f) => {
                        let level = self.lock_level(Level::Medium, table);
                        self.push(r, rules::UNKNOWN_DEFAULT, level, Some(table), format!("DEFAULT uses {f}, whose volatility is unknown; if volatile, adding {table}.{col} rewrites the table."));
                    }
                    Volatility::Stable => {}
                }
            }
        }
        if not_null && default.is_none() {
            let level = match (self.is_new(table), self.opts.row_counts.get(table)) {
                (true, _) | (_, Some(0)) => Level::Low,
                (_, Some(_)) => Level::High,
                (_, None) => Level::Medium,
            };
            self.push(
                r,
                rules::NOT_NULL_NO_DEFAULT,
                level,
                Some(table),
                format!(
                    "ADD COLUMN {col} NOT NULL without a DEFAULT fails if {table} has any rows."
                ),
            );
        }
        rewrite
    }

    /// Returns true when the type change rewrites the table.
    fn alter_type(
        &self,
        table: &str,
        column: &str,
        cd: &pg_query::protobuf::ColumnDef,
        r: &mut StatementReport,
    ) -> bool {
        let Some(new) = cd.type_name.as_ref().map(SqlType::from_type_name) else {
            return false;
        };
        // In ALTER COLUMN TYPE, the USING expression is stored as raw_default.
        let has_using = cd.raw_default.is_some();
        let old = self
            .catalog
            .table(table)
            .and_then(|t| t.column(column))
            .and_then(|c| c.ty.clone());
        let change = match (&old, has_using) {
            (_, true) => Some(TypeChange::Rewrite),
            (Some(old), false) => Some(type_change(old, &new)),
            (None, false) => None,
        };
        let from = old
            .as_ref()
            .map(|o| format!(" from {}", o.display()))
            .unwrap_or_default();
        match change {
            Some(TypeChange::NoRewrite) => false,
            Some(TypeChange::Rewrite) => {
                let level = self.lock_level(Level::High, table);
                self.push(r, rules::TYPE_CHANGE_REWRITE, level, Some(table), format!("Changing {table}.{column}{from} to {} rewrites the table under ACCESS EXCLUSIVE.", new.display()));
                true
            }
            Some(TypeChange::RewriteUnlessUtc) => {
                let level = self.lock_level(Level::High, table);
                self.push(r, rules::TIMESTAMPTZ_CHANGE, level, Some(table), format!("Changing {table}.{column}{from} to {} rewrites the table unless TimeZone is UTC.", new.display()));
                true
            }
            None => {
                let level = self.lock_level(Level::Medium, table);
                self.push(r, rules::TYPE_CHANGE_UNKNOWN, level, Some(table), format!("The current type of {table}.{column} is unknown; changing it to {} may rewrite the table.", new.display()));
                false
            }
        }
    }

    fn add_constraint(
        &self,
        table: &str,
        k: &pg_query::protobuf::Constraint,
        r: &mut StatementReport,
    ) {
        match ConstrType::try_from(k.contype) {
            Ok(ConstrType::ConstrForeign) => {
                let target = k.pktable.as_ref().map(rel_name).unwrap_or_default();
                lock(r, &target, LockMode::ShareRowExclusive);
                if !k.skip_validation {
                    let level = self.lock_level(Level::Medium, table);
                    self.push(r, rules::FK_NOT_VALID, level, Some(table), format!("Adding a foreign key from {table} to {target} checks every row of {table} and blocks writes to both tables."));
                }
                if k.fk_del_action == "c" {
                    self.push(r, rules::CASCADE_FK, Level::Medium, Some(table), format!("Deleting a row in {target} will silently delete matching rows in {table}."));
                }
            }
            Ok(ConstrType::ConstrCheck) if !k.skip_validation => {
                let level = self.lock_level(Level::Medium, table);
                self.push(
                    r,
                    rules::CHECK_NOT_VALID,
                    level,
                    Some(table),
                    format!(
                        "Adding CHECK {} scans every row of {table} under ACCESS EXCLUSIVE.",
                        constraint_label(k)
                    ),
                );
            }
            Ok(
                ConstrType::ConstrPrimary | ConstrType::ConstrUnique | ConstrType::ConstrExclusion,
            ) if k.indexname.is_empty() => {
                let level = self.lock_level(Level::Medium, table);
                self.push(
                    r,
                    rules::UNIQUE_WITHOUT_INDEX,
                    level,
                    Some(table),
                    format!(
                        "Adding {} builds an index on {table} under ACCESS EXCLUSIVE.",
                        constraint_label(k)
                    ),
                );
            }
            _ => {}
        }
    }

    fn create_index(
        &self,
        i: &pg_query::protobuf::IndexStmt,
        s: &Session,
        r: &mut StatementReport,
    ) {
        let Some(rel) = &i.relation else { return };
        let table = rel_name(rel);
        let name = if i.idxname.is_empty() {
            "unnamed index".to_string()
        } else {
            i.idxname.clone()
        };
        if i.concurrent {
            lock(r, &table, LockMode::ShareUpdateExclusive);
            if s.in_transaction {
                self.push(
                    r,
                    rules::CONCURRENTLY_IN_TX,
                    Level::High,
                    Some(&table),
                    format!("CREATE INDEX CONCURRENTLY {name} inside a transaction block fails."),
                );
            }
        } else {
            lock(r, &table, LockMode::Share);
            if !self.is_new(&table) {
                let level = self.lock_level(Level::Medium, &table);
                self.push(
                    r,
                    rules::INDEX_NOT_CONCURRENT,
                    level,
                    Some(&table),
                    format!("CREATE INDEX {name} blocks writes to {table} for the whole build."),
                );
            }
        }
    }

    fn drop(&self, d: &pg_query::protobuf::DropStmt, s: &Session, r: &mut StatementReport) {
        let names = object_names(&d.objects);
        match ObjectType::try_from(d.remove_type) {
            Ok(ObjectType::ObjectTable) => {
                for table in names {
                    lock(r, &table, LockMode::AccessExclusive);
                    let refs = self.catalog.referencing(&table);
                    let extra = if refs.is_empty() {
                        String::new()
                    } else {
                        format!(" Referenced by: {}.", refs.join(", "))
                    };
                    let level = self.destructive_level(Level::Critical, &table);
                    self.push(
                        r,
                        rules::DROP_TABLE,
                        level,
                        Some(&table),
                        format!("Drops table {table} and its data.{extra}"),
                    );
                }
            }
            Ok(ObjectType::ObjectIndex) => {
                for index in names {
                    let table = self.catalog.indexes.get(&index).cloned();
                    if d.concurrent {
                        if s.in_transaction {
                            self.push(r, rules::CONCURRENTLY_IN_TX, Level::High, table.as_deref(), format!("DROP INDEX CONCURRENTLY {index} inside a transaction block fails."));
                        }
                        if let Some(t) = &table {
                            lock(r, t, LockMode::ShareUpdateExclusive);
                        }
                    } else {
                        if let Some(t) = &table {
                            lock(r, t, LockMode::AccessExclusive);
                        }
                        let level = table
                            .as_deref()
                            .map(|t| self.lock_level(Level::Medium, t))
                            .unwrap_or(Level::Medium);
                        self.push(
                            r,
                            rules::DROP_INDEX_NOT_CONCURRENT,
                            level,
                            table.as_deref(),
                            format!("DROP INDEX {index} takes ACCESS EXCLUSIVE on its table."),
                        );
                    }
                }
            }
            Ok(ObjectType::ObjectSchema) => {
                for schema in names {
                    self.push(
                        r,
                        rules::DROP_SCHEMA,
                        Level::Critical,
                        None,
                        format!("DROP SCHEMA {schema} deletes everything in it."),
                    );
                }
            }
            _ => {}
        }
    }

    fn rewrite_statement(&self, r: &mut StatementReport, table: &str, message: String) {
        lock(r, table, LockMode::AccessExclusive);
        r.rewrites.push(table.to_string());
        let level = self.lock_level(Level::High, table);
        self.push(r, rules::TABLE_REWRITE, level, Some(table), message);
    }

    /// SR012: the first statement that blocks writes on an existing table
    /// without a `lock_timeout` in effect gets one advisory finding.
    fn lock_timeout_check(&self, s: &mut Session, r: &mut StatementReport) {
        if s.lock_timeout_set || s.lock_timeout_warned {
            return;
        }
        let hit = r
            .locks
            .iter()
            .find(|l| l.mode.blocks_writes() && !self.is_new(&l.table))
            .map(|l| (l.table.clone(), l.mode));
        if let Some((table, mode)) = hit {
            s.lock_timeout_warned = true;
            self.push(
                r,
                rules::MISSING_LOCK_TIMEOUT,
                Level::Low,
                Some(&table),
                format!(
                    "Takes {} on {table} with no lock_timeout set.",
                    mode.sql_name()
                ),
            );
        }
    }

    // ── levels ─────────────────────────────────────────────────────────────

    fn is_new(&self, table: &str) -> bool {
        self.catalog
            .table(table)
            .is_some_and(|t| t.created_in_migration)
    }

    /// Level for a lock or rewrite on `table`. A table created in this
    /// migration is empty: Low. Known row counts move the level: under
    /// 10,000 rows is Low, over 1,000,000 raises Medium to High.
    fn lock_level(&self, base: Level, table: &str) -> Level {
        if self.is_new(table) {
            return Level::Low;
        }
        match self.opts.row_counts.get(table) {
            Some(&n) if n < 10_000 => Level::Low,
            Some(&n) if n >= 1_000_000 && base == Level::Medium => Level::High,
            _ => base,
        }
    }

    /// Level for data loss. Only a table created in this migration lowers it.
    fn destructive_level(&self, base: Level, table: &str) -> Level {
        if self.is_new(table) {
            Level::Low
        } else {
            base
        }
    }

    fn push(
        &self,
        r: &mut StatementReport,
        rule: &'static Rule,
        level: Level,
        table: Option<&str>,
        message: String,
    ) {
        let disabled = self
            .opts
            .disabled_rules
            .iter()
            .any(|d| d.eq_ignore_ascii_case(rule.id) || d.eq_ignore_ascii_case(rule.name));
        if disabled {
            return;
        }
        r.findings.push(Finding {
            rule_id: rule.id,
            rule_name: rule.name,
            level,
            table: table.map(str::to_string),
            message,
            why: rule.why,
            fix: rule.fix,
        });
    }
}

// ── parsing ────────────────────────────────────────────────────────────────

/// Parse a whole file. When the file has a syntax error somewhere, split it
/// with Postgres's scanner and parse each statement alone, so one bad
/// statement does not hide the rest.
fn parse_statements(sql: &str) -> Vec<Parsed> {
    match pg_query::parse(sql, 0) {
        Ok(result) => result
            .protobuf
            .stmts
            .iter()
            .map(|raw| {
                let start = raw.stmt_location.max(0) as usize;
                let end = if raw.stmt_len > 0 {
                    start + raw.stmt_len as usize
                } else {
                    sql.len()
                };
                let (line, text) = locate(sql, start, end.min(sql.len()));
                Parsed {
                    line,
                    sql: text,
                    node: raw
                        .stmt
                        .as_ref()
                        .and_then(|s| s.node.clone())
                        .ok_or_else(|| "empty statement".to_string()),
                }
            })
            .collect(),
        Err(_) => {
            let pieces = pg_query::split_with_scanner(sql).unwrap_or_else(|_| vec![sql]);
            pieces
                .into_iter()
                .filter(|p| !p.trim().is_empty())
                .map(|piece| {
                    let start = piece.as_ptr() as usize - sql.as_ptr() as usize;
                    let (line, text) = locate(sql, start, start + piece.len());
                    let node = match pg_query::parse(piece, 0) {
                        Ok(r) => r
                            .protobuf
                            .stmts
                            .first()
                            .and_then(|s| s.stmt.as_ref())
                            .and_then(|s| s.node.clone())
                            .ok_or_else(|| "empty statement".to_string()),
                        Err(e) => Err(e.to_string()),
                    };
                    Parsed {
                        line,
                        sql: text,
                        node,
                    }
                })
                .collect()
        }
    }
}

/// Line number and text of `sql[start..end]`, skipping leading blank lines
/// and `--` comments.
fn locate(sql: &str, start: usize, end: usize) -> (usize, String) {
    let slice = &sql[start..end];
    let mut offset = 0;
    for l in slice.split_inclusive('\n') {
        let t = l.trim();
        if t.is_empty() || t.starts_with("--") {
            offset += l.len();
        } else {
            break;
        }
    }
    let body = slice[offset.min(slice.len())..].trim();
    let leading_ws = slice[offset.min(slice.len())..].len()
        - slice[offset.min(slice.len())..].trim_start().len();
    let line = sql[..start + offset + leading_ws].matches('\n').count() + 1;
    (line, body.trim_end_matches(';').trim().to_string())
}

// ── expression helpers ─────────────────────────────────────────────────────

enum Volatility {
    /// Constant, immutable or stable: evaluated once by ADD COLUMN.
    Stable,
    Volatile(String),
    Unknown(String),
}

/// Functions Postgres marks VOLATILE that appear in column defaults.
const VOLATILE_FUNCTIONS: &[&str] = &[
    "random",
    "random_normal",
    "gen_random_uuid",
    "gen_random_bytes",
    "uuid_generate_v1",
    "uuid_generate_v1mc",
    "uuid_generate_v4",
    "uuidv4",
    "uuidv7",
    "clock_timestamp",
    "timeofday",
    "nextval",
    "setseed",
];

/// Common default functions that are IMMUTABLE or STABLE.
const STABLE_FUNCTIONS: &[&str] = &[
    "now",
    "transaction_timestamp",
    "statement_timestamp",
    "current_setting",
    "lower",
    "upper",
    "concat",
    "md5",
    "length",
    "to_char",
    "to_timestamp",
    "to_date",
    "date_trunc",
    "make_interval",
    "jsonb_build_object",
    "json_build_object",
    "jsonb_build_array",
    "json_build_array",
    "array_fill",
];

fn volatility(node: &NodeEnum) -> Volatility {
    fn combine(a: Volatility, b: Volatility) -> Volatility {
        match (a, b) {
            (Volatility::Volatile(f), _) | (_, Volatility::Volatile(f)) => Volatility::Volatile(f),
            (Volatility::Unknown(f), _) | (_, Volatility::Unknown(f)) => Volatility::Unknown(f),
            _ => Volatility::Stable,
        }
    }
    fn all(nodes: &[pg_query::protobuf::Node]) -> Volatility {
        nodes
            .iter()
            .filter_map(|n| n.node.as_ref())
            .map(volatility)
            .fold(Volatility::Stable, combine)
    }
    match node {
        NodeEnum::AConst(_) | NodeEnum::SqlvalueFunction(_) => Volatility::Stable,
        NodeEnum::TypeCast(c) => c
            .arg
            .as_ref()
            .and_then(|a| a.node.as_ref())
            .map(volatility)
            .unwrap_or(Volatility::Stable),
        NodeEnum::FuncCall(f) => {
            let name = f
                .funcname
                .iter()
                .rev()
                .find_map(|n| match &n.node {
                    Some(NodeEnum::String(s)) => Some(s.sval.to_ascii_lowercase()),
                    _ => None,
                })
                .unwrap_or_default();
            if VOLATILE_FUNCTIONS.contains(&name.as_str()) {
                Volatility::Volatile(name)
            } else if STABLE_FUNCTIONS.contains(&name.as_str()) {
                all(&f.args)
            } else {
                Volatility::Unknown(format!("{name}()"))
            }
        }
        NodeEnum::AExpr(e) => {
            let l = e
                .lexpr
                .as_ref()
                .and_then(|n| n.node.as_ref())
                .map(volatility)
                .unwrap_or(Volatility::Stable);
            let r = e
                .rexpr
                .as_ref()
                .and_then(|n| n.node.as_ref())
                .map(volatility)
                .unwrap_or(Volatility::Stable);
            combine(l, r)
        }
        NodeEnum::BoolExpr(b) => all(&b.args),
        NodeEnum::CoalesceExpr(c) => all(&c.args),
        NodeEnum::AArrayExpr(a) => all(&a.elements),
        NodeEnum::List(l) => all(&l.items),
        _ => Volatility::Unknown("an expression".into()),
    }
}

fn lock(r: &mut StatementReport, table: &str, mode: LockMode) {
    if table.is_empty() {
        return;
    }
    match r.locks.iter_mut().find(|l| l.table == table) {
        Some(l) => l.mode = l.mode.max(mode),
        None => r.locks.push(TableLock {
            table: table.to_string(),
            mode,
        }),
    }
}

fn range_var(n: &pg_query::protobuf::Node) -> Option<&pg_query::protobuf::RangeVar> {
    match &n.node {
        Some(NodeEnum::RangeVar(rv)) => Some(rv),
        _ => None,
    }
}

fn def_name(n: &pg_query::protobuf::Node) -> Option<&str> {
    match &n.node {
        Some(NodeEnum::DefElem(d)) => Some(d.defname.as_str()),
        _ => None,
    }
}

/// `SET lock_timeout = 0` (or '0') turns the timeout off.
fn is_zero(n: &pg_query::protobuf::Node) -> bool {
    use pg_query::protobuf::a_const::Val;
    match &n.node {
        Some(NodeEnum::AConst(c)) => match &c.val {
            Some(Val::Ival(i)) => i.ival == 0,
            Some(Val::Sval(s)) => s.sval.trim() == "0",
            _ => false,
        },
        _ => false,
    }
}

fn constraint_label(k: &pg_query::protobuf::Constraint) -> String {
    let kind = match ConstrType::try_from(k.contype) {
        Ok(ConstrType::ConstrPrimary) => "PRIMARY KEY",
        Ok(ConstrType::ConstrUnique) => "UNIQUE",
        Ok(ConstrType::ConstrExclusion) => "EXCLUDE",
        Ok(ConstrType::ConstrCheck) => "CHECK",
        _ => "constraint",
    };
    if k.conname.is_empty() {
        kind.to_string()
    } else {
        format!("{kind} {}", k.conname)
    }
}
