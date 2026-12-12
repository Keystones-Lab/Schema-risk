//! A model of the database schema as a migration runs.
//!
//! Many rules depend on the schema *before* a statement: a type change is safe
//! or not depending on the old type; an index on a table created earlier in
//! the same migration is harmless because the table is still empty. The
//! catalog is filled from schema files (`--schema`), earlier migrations, or the
//! live database, then updated statement by statement.

use crate::sqltype::SqlType;
use pg_query::protobuf::{AlterTableType, ConstrType, NullTestType};
use pg_query::NodeEnum;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct Column {
    pub name: String,
    /// `None` when the column came from a source that did not say (rare).
    pub ty: Option<SqlType>,
    pub not_null: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckConstraint {
    pub name: String,
    /// Validated checks let `SET NOT NULL` skip its table scan (PG12+).
    pub validated: bool,
    /// `Some(col)` when the check is exactly `col IS NOT NULL`.
    pub not_null_column: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForeignKey {
    pub name: String,
    pub to_table: String,
    pub on_delete_cascade: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    pub checks: Vec<CheckConstraint>,
    pub foreign_keys: Vec<ForeignKey>,
    /// Created by the migration under analysis, so it is still empty and
    /// unused: locks and rewrites on it are harmless.
    pub created_in_migration: bool,
}

impl Table {
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == name)
    }
    fn column_mut(&mut self, name: &str) -> Option<&mut Column> {
        self.columns.iter_mut().find(|c| c.name == name)
    }
    /// A validated `CHECK (col IS NOT NULL)` exists for this column.
    pub fn has_validated_not_null_check(&self, column: &str) -> bool {
        self.checks
            .iter()
            .any(|c| c.validated && c.not_null_column.as_deref() == Some(column))
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Catalog {
    pub tables: BTreeMap<String, Table>,
    /// index name -> table name, for `DROP INDEX` and `REINDEX INDEX`.
    pub indexes: BTreeMap<String, String>,
}

impl Catalog {
    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.get(name)
    }

    /// Tables with a foreign key pointing at `table`.
    pub fn referencing(&self, table: &str) -> Vec<String> {
        self.tables
            .values()
            .filter(|t| t.name != table && t.foreign_keys.iter().any(|f| f.to_table == table))
            .map(|t| t.name.clone())
            .collect()
    }

    /// Mark every table as pre-existing. Called when a migration file ends:
    /// for the next file, tables it created are deployed and may hold data.
    pub fn settle(&mut self) {
        for t in self.tables.values_mut() {
            t.created_in_migration = false;
        }
    }

    /// Update the model after `stmt` has run. `in_migration` marks new
    /// tables as created by the migration under analysis.
    pub fn apply(&mut self, stmt: &NodeEnum, in_migration: bool) {
        match stmt {
            NodeEnum::CreateStmt(c) => {
                let Some(rel) = &c.relation else { return };
                let name = rel_name(rel);
                let mut table = Table {
                    name: name.clone(),
                    columns: Vec::new(),
                    checks: Vec::new(),
                    foreign_keys: Vec::new(),
                    created_in_migration: in_migration,
                };
                for elt in &c.table_elts {
                    match &elt.node {
                        Some(NodeEnum::ColumnDef(cd)) => {
                            let not_null = cd.is_not_null
                                || cd.constraints.iter().any(|k| {
                                    matches!(&k.node, Some(NodeEnum::Constraint(k))
                                        if k.contype == ConstrType::ConstrNotnull as i32
                                        || k.contype == ConstrType::ConstrPrimary as i32)
                                });
                            for k in &cd.constraints {
                                if let Some(NodeEnum::Constraint(k)) = &k.node {
                                    if k.contype == ConstrType::ConstrForeign as i32 {
                                        table.foreign_keys.push(foreign_key(k));
                                    }
                                }
                            }
                            table.columns.push(Column {
                                name: cd.colname.clone(),
                                ty: cd.type_name.as_ref().map(SqlType::from_type_name),
                                not_null,
                            });
                        }
                        Some(NodeEnum::Constraint(k)) => add_constraint(&mut table, k),
                        _ => {}
                    }
                }
                // CREATE TABLE IF NOT EXISTS on an existing table is a no-op.
                if c.if_not_exists && self.tables.contains_key(&name) {
                    return;
                }
                self.tables.insert(name, table);
            }
            NodeEnum::AlterTableStmt(a) => {
                let Some(rel) = &a.relation else { return };
                let name = rel_name(rel);
                let table = self.tables.entry(name.clone()).or_insert_with(|| Table {
                    name: name.clone(),
                    columns: Vec::new(),
                    checks: Vec::new(),
                    foreign_keys: Vec::new(),
                    created_in_migration: false,
                });
                for cmd in &a.cmds {
                    let Some(NodeEnum::AlterTableCmd(cmd)) = &cmd.node else {
                        continue;
                    };
                    let def = cmd.def.as_ref().and_then(|d| d.node.as_ref());
                    let Ok(t) = AlterTableType::try_from(cmd.subtype) else {
                        continue;
                    };
                    match t {
                        AlterTableType::AtAddColumn => {
                            if let Some(NodeEnum::ColumnDef(cd)) = def {
                                table.columns.retain(|c| c.name != cd.colname);
                                table.columns.push(Column {
                                    name: cd.colname.clone(),
                                    ty: cd.type_name.as_ref().map(SqlType::from_type_name),
                                    not_null: cd.is_not_null,
                                });
                            }
                        }
                        AlterTableType::AtDropColumn => {
                            table.columns.retain(|c| c.name != cmd.name)
                        }
                        AlterTableType::AtAlterColumnType => {
                            if let (Some(NodeEnum::ColumnDef(cd)), Some(col)) =
                                (def, table.column_mut(&cmd.name))
                            {
                                col.ty = cd.type_name.as_ref().map(SqlType::from_type_name);
                            }
                        }
                        AlterTableType::AtSetNotNull => {
                            if let Some(col) = table.column_mut(&cmd.name) {
                                col.not_null = true;
                            }
                        }
                        AlterTableType::AtDropNotNull => {
                            if let Some(col) = table.column_mut(&cmd.name) {
                                col.not_null = false;
                            }
                        }
                        AlterTableType::AtAddConstraint => {
                            if let Some(NodeEnum::Constraint(k)) = def {
                                add_constraint(table, k);
                            }
                        }
                        AlterTableType::AtValidateConstraint => {
                            for c in table.checks.iter_mut().filter(|c| c.name == cmd.name) {
                                c.validated = true;
                            }
                        }
                        AlterTableType::AtDropConstraint => {
                            table.checks.retain(|c| c.name != cmd.name);
                            table.foreign_keys.retain(|f| f.name != cmd.name);
                        }
                        _ => {}
                    }
                }
            }
            NodeEnum::RenameStmt(r) => {
                let Some(rel) = &r.relation else { return };
                let old = rel_name(rel);
                // rename_type: ObjectTable = rename table, ObjectColumn = rename column
                if r.rename_type == pg_query::protobuf::ObjectType::ObjectTable as i32 {
                    if let Some(mut t) = self.tables.remove(&old) {
                        t.name = r.newname.clone();
                        self.tables.insert(r.newname.clone(), t);
                    }
                } else if r.rename_type == pg_query::protobuf::ObjectType::ObjectColumn as i32 {
                    if let Some(col) = self
                        .tables
                        .get_mut(&old)
                        .and_then(|t| t.column_mut(&r.subname))
                    {
                        col.name = r.newname.clone();
                    }
                }
            }
            NodeEnum::DropStmt(d) => {
                if d.remove_type == pg_query::protobuf::ObjectType::ObjectTable as i32 {
                    for name in object_names(&d.objects) {
                        self.tables.remove(&name);
                    }
                } else if d.remove_type == pg_query::protobuf::ObjectType::ObjectIndex as i32 {
                    for name in object_names(&d.objects) {
                        self.indexes.remove(&name);
                    }
                }
            }
            NodeEnum::IndexStmt(i) => {
                if let Some(rel) = &i.relation {
                    if !i.idxname.is_empty() {
                        self.indexes.insert(i.idxname.clone(), rel_name(rel));
                    }
                }
            }
            _ => {}
        }
    }
}

fn add_constraint(table: &mut Table, k: &pg_query::protobuf::Constraint) {
    if k.contype == ConstrType::ConstrCheck as i32 {
        let not_null_column = k.raw_expr.as_ref().and_then(|e| match &e.node {
            Some(NodeEnum::NullTest(n)) if n.nulltesttype == NullTestType::IsNotNull as i32 => n
                .arg
                .as_ref()
                .and_then(|a| column_ref_name(a.node.as_ref()?)),
            _ => None,
        });
        table.checks.push(CheckConstraint {
            name: k.conname.clone(),
            validated: !k.skip_validation,
            not_null_column,
        });
    } else if k.contype == ConstrType::ConstrForeign as i32 {
        table.foreign_keys.push(foreign_key(k));
    }
}

fn foreign_key(k: &pg_query::protobuf::Constraint) -> ForeignKey {
    ForeignKey {
        name: k.conname.clone(),
        to_table: k.pktable.as_ref().map(rel_name).unwrap_or_default(),
        // fk_del_action: 'c' = CASCADE (Postgres's FKCONSTR_ACTION_CASCADE)
        on_delete_cascade: k.fk_del_action == "c",
    }
}

/// `schema.table`, or just `table` for the default `public` schema.
pub fn rel_name(rel: &pg_query::protobuf::RangeVar) -> String {
    if rel.schemaname.is_empty() || rel.schemaname == "public" {
        rel.relname.clone()
    } else {
        format!("{}.{}", rel.schemaname, rel.relname)
    }
}

/// Names in a `DROP` statement's object list: each is a `List` of `String`s.
pub fn object_names(objects: &[pg_query::protobuf::Node]) -> Vec<String> {
    objects
        .iter()
        .filter_map(|o| match &o.node {
            Some(NodeEnum::List(l)) => {
                let parts: Vec<&str> = l
                    .items
                    .iter()
                    .filter_map(|i| match &i.node {
                        Some(NodeEnum::String(s)) => Some(s.sval.as_str()),
                        _ => None,
                    })
                    .collect();
                match parts.as_slice() {
                    ["public", name] => Some(name.to_string()),
                    [] => None,
                    _ => Some(parts.join(".")),
                }
            }
            Some(NodeEnum::String(s)) => Some(s.sval.clone()),
            _ => None,
        })
        .collect()
}

fn column_ref_name(node: &NodeEnum) -> Option<String> {
    match node {
        NodeEnum::ColumnRef(c) => c.fields.iter().rev().find_map(|f| match &f.node {
            Some(NodeEnum::String(s)) => Some(s.sval.clone()),
            _ => None,
        }),
        _ => None,
    }
}
