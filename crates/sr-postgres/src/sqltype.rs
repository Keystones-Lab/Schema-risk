//! Column types, and whether changing one type into another rewrites the table.
//!
//! `ALTER COLUMN ... TYPE` rewrites the whole table under an ACCESS EXCLUSIVE
//! lock unless Postgres can prove the old values are already valid for the new
//! type ("binary coercible"). The cases where it can are few and specific;
//! every one of them below was checked on a real server with
//! `scripts/probe.sh` (the table's `relfilenode` does not change).

use pg_query::protobuf::{a_const, TypeName};
use pg_query::NodeEnum;
use serde::Serialize;

/// A normalised column type: `varchar(10)` is `{ name: "varchar", mods: [10] }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SqlType {
    /// Canonical name: `int4`, `int8`, `varchar`, `bpchar`, `numeric`, `text`...
    pub name: String,
    /// Type modifiers: the length of `varchar(n)`, precision and scale of `numeric(p,s)`.
    pub mods: Vec<i64>,
    /// `int[]` and friends.
    pub array: bool,
}

/// What changing a column's type does to the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum TypeChange {
    /// Metadata-only: the stored values are already valid for the new type.
    NoRewrite,
    /// Every row is rewritten under ACCESS EXCLUSIVE.
    Rewrite,
    /// `timestamp` <-> `timestamptz`: Postgres 12+ skips the rewrite only when
    /// the session `TimeZone` is UTC. Treated as a rewrite unless proven otherwise.
    RewriteUnlessUtc,
}

impl SqlType {
    /// Build from the parser's `TypeName` node.
    pub fn from_type_name(t: &TypeName) -> Self {
        let names: Vec<String> = t
            .names
            .iter()
            .filter_map(|n| match &n.node {
                Some(NodeEnum::String(s)) => Some(s.sval.to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        // `varchar(10)` parses as ["pg_catalog", "varchar"]; `text` as ["text"].
        let raw = names
            .iter()
            .rev()
            .find(|n| n.as_str() != "pg_catalog")
            .cloned()
            .unwrap_or_default();
        let mods = t
            .typmods
            .iter()
            .filter_map(|m| match &m.node {
                Some(NodeEnum::AConst(c)) => match &c.val {
                    Some(a_const::Val::Ival(i)) => Some(i.ival as i64),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        SqlType {
            name: canonical(&raw).to_string(),
            mods,
            array: !t.array_bounds.is_empty(),
        }
    }

    /// Serial pseudo-types fill every existing row from a sequence.
    pub fn is_serial(&self) -> bool {
        matches!(
            self.name.as_str(),
            "serial" | "bigserial" | "smallserial" | "serial4" | "serial8" | "serial2"
        )
    }

    /// Human-readable form, as Postgres prints it.
    pub fn display(&self) -> String {
        let base = match self.name.as_str() {
            "int4" => "integer",
            "int8" => "bigint",
            "int2" => "smallint",
            "bpchar" => "char",
            "float8" => "double precision",
            "float4" => "real",
            "bool" => "boolean",
            other => other,
        };
        let mut s = base.to_string();
        if !self.mods.is_empty() {
            let mods: Vec<String> = self.mods.iter().map(|m| m.to_string()).collect();
            s = format!("{}({})", s, mods.join(","));
        }
        if self.array {
            s.push_str("[]");
        }
        s
    }
}

fn canonical(name: &str) -> &str {
    match name {
        "int" | "integer" | "int4" => "int4",
        "bigint" | "int8" => "int8",
        "smallint" | "int2" => "int2",
        "varchar" | "character varying" => "varchar",
        "char" | "character" | "bpchar" => "bpchar",
        "numeric" | "decimal" => "numeric",
        "bool" | "boolean" => "bool",
        "float8" | "double precision" => "float8",
        "float4" | "real" => "float4",
        "varbit" | "bit varying" => "varbit",
        other => other,
    }
}

/// Does changing a column from `old` to `new` rewrite the table?
pub fn type_change(old: &SqlType, new: &SqlType) -> TypeChange {
    use TypeChange::*;
    if old.array != new.array {
        return Rewrite;
    }
    if old == new {
        return NoRewrite;
    }
    // A length limit that is removed or raised keeps every stored value valid.
    let length_ok = |o: &SqlType, n: &SqlType| match (o.mods.first(), n.mods.first()) {
        (_, None) => true,
        (Some(a), Some(b)) => b >= a,
        (None, Some(_)) => false,
    };
    match (old.name.as_str(), new.name.as_str()) {
        ("varchar", "varchar") | ("varbit", "varbit") => {
            if length_ok(old, new) {
                NoRewrite
            } else {
                Rewrite
            }
        }
        ("varchar", "text") | ("text", "text") => NoRewrite,
        ("text", "varchar") => {
            if new.mods.is_empty() {
                NoRewrite
            } else {
                Rewrite
            }
        }
        ("numeric", "numeric") => {
            if new.mods.is_empty() {
                return NoRewrite; // unconstrained numeric holds any value
            }
            if old.mods.is_empty() {
                return Rewrite; // adding a precision limit must check every row
            }
            let (op, os) = (old.mods[0], old.mods.get(1).copied().unwrap_or(0));
            let (np, ns) = (new.mods[0], new.mods.get(1).copied().unwrap_or(0));
            if ns == os && np >= op {
                NoRewrite
            } else {
                Rewrite
            }
        }
        ("cidr", "inet") => NoRewrite,
        ("timestamp", "timestamptz") | ("timestamptz", "timestamp") => RewriteUnlessUtc,
        _ => Rewrite,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(name: &str, mods: &[i64]) -> SqlType {
        SqlType {
            name: name.into(),
            mods: mods.to_vec(),
            array: false,
        }
    }

    // Each case below was measured on Postgres 19 with scripts/probe.sh.
    #[test]
    fn measured_type_changes() {
        use TypeChange::*;
        let cases = [
            (t("varchar", &[10]), t("varchar", &[20]), NoRewrite),
            (t("varchar", &[10]), t("varchar", &[5]), Rewrite),
            (t("varchar", &[10]), t("text", &[]), NoRewrite),
            (t("varchar", &[10]), t("varchar", &[]), NoRewrite),
            (t("text", &[]), t("varchar", &[]), NoRewrite),
            (t("text", &[]), t("varchar", &[50]), Rewrite),
            (t("numeric", &[5, 2]), t("numeric", &[8, 2]), NoRewrite),
            (t("numeric", &[5, 2]), t("numeric", &[8, 3]), Rewrite),
            (t("numeric", &[5, 2]), t("numeric", &[]), NoRewrite),
            (t("numeric", &[]), t("numeric", &[12, 2]), Rewrite),
            (t("bpchar", &[5]), t("bpchar", &[10]), Rewrite),
            (t("bpchar", &[5]), t("text", &[]), Rewrite),
            (t("varbit", &[4]), t("varbit", &[8]), NoRewrite),
            (t("cidr", &[]), t("inet", &[]), NoRewrite),
            (t("int4", &[]), t("int8", &[]), Rewrite),
            (t("int4", &[]), t("text", &[]), Rewrite),
            (t("json", &[]), t("jsonb", &[]), Rewrite),
            (t("timestamp", &[]), t("timestamptz", &[]), RewriteUnlessUtc),
        ];
        for (old, new, want) in cases {
            assert_eq!(
                type_change(&old, &new),
                want,
                "{} -> {}",
                old.display(),
                new.display()
            );
        }
    }

    #[test]
    fn parses_type_names() {
        let r = pg_query::parse(
            "CREATE TABLE t (a varchar(10), b numeric(5,2), c text, d int, e char(3)[])",
            0,
        )
        .unwrap();
        let Some(NodeEnum::CreateStmt(c)) =
            r.protobuf.stmts[0].stmt.as_ref().unwrap().node.as_ref()
        else {
            panic!()
        };
        let types: Vec<String> = c
            .table_elts
            .iter()
            .filter_map(|e| match &e.node {
                Some(NodeEnum::ColumnDef(cd)) => {
                    Some(SqlType::from_type_name(cd.type_name.as_ref().unwrap()).display())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            types,
            [
                "varchar(10)",
                "numeric(5,2)",
                "text",
                "integer",
                "char(3)[]"
            ]
        );
    }
}
