//! Bridge from `sr-postgres` (the libpg_query analyzer) to this crate's
//! report types.
//!
//! The analyzer decides; this module only translates its [`Analysis`] into
//! the [`MigrationReport`] and [`FixSuggestion`] shapes that the terminal,
//! JSON, SARIF, CI-comment and guard outputs already understand.

use crate::recommendation::{FixSeverity, FixSuggestion};
use crate::types::{DetectedOperation, MigrationReport, RiskLevel};
use chrono::Utc;
use sr_postgres::{Analysis, Level};
use std::collections::{HashMap, HashSet};

/// Rule ids whose finding means an index is (re)built.
const INDEX_BUILD_RULES: &[&str] = &["SR007", "SR008", "SR019"];

pub fn risk_level(level: Level) -> RiskLevel {
    match level {
        Level::Low => RiskLevel::Low,
        Level::Medium => RiskLevel::Medium,
        Level::High => RiskLevel::High,
        Level::Critical => RiskLevel::Critical,
    }
}

/// A score per level, chosen so `RiskLevel::from_score(score_for(l)) == l`
/// and so Medium (40) reaches the guard's trigger (`score >= 40`).
pub fn score_for(level: Level) -> u32 {
    match level {
        Level::Low => 10,
        Level::Medium => 40,
        Level::High => 70,
        Level::Critical => 120,
    }
}

/// Build the report for one file.
pub fn report(
    file: &str,
    analysis: &Analysis,
    row_counts: &HashMap<String, u64>,
    pg_version: u32,
) -> MigrationReport {
    let mut operations = Vec::new();
    let mut affected: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    let mut recommendations = Vec::new();
    let mut seen_rec = HashSet::new();
    let mut lock_secs: Option<u64> = None;

    for stmt in &analysis.statements {
        for l in &stmt.locks {
            affected.push(l.table.clone());
        }
        let summary = one_line(&stmt.sql, 120);

        // Lock estimate: only where a row count is known. 1 s per statement
        // plus 1 s per 100k rows scanned, 5 s per 100k rows rewritten or indexed.
        let heavy = !stmt.rewrites.is_empty()
            || stmt
                .findings
                .iter()
                .any(|f| INDEX_BUILD_RULES.contains(&f.rule_id));
        for l in stmt.locks.iter().filter(|l| l.mode.blocks_writes()) {
            if let Some(&rows) = row_counts.get(&l.table) {
                let per = if heavy { 5 } else { 1 };
                *lock_secs.get_or_insert(0) += 1 + rows / 100_000 * per;
            }
        }

        for f in &stmt.findings {
            let tables: Vec<String> = f.table.iter().cloned().collect();
            let blocks = stmt
                .locks
                .iter()
                .any(|l| l.mode.blocks_writes() && Some(&l.table) == f.table.as_ref());
            operations.push(DetectedOperation {
                description: format!("{summary} (line {})", stmt.line),
                tables,
                risk_level: risk_level(f.level),
                score: score_for(f.level),
                warning: Some(format!("{}: {}", f.rule_id, f.message)),
                acquires_lock: blocks,
                index_rebuild: !stmt.rewrites.is_empty() || INDEX_BUILD_RULES.contains(&f.rule_id),
            });
            warnings.push(format!("{}: {}", f.rule_id, f.message));
            if let Some(first) = f.fix.lines().next().filter(|l| !l.is_empty()) {
                if seen_rec.insert(f.rule_id) {
                    recommendations.push(format!("{} ({}): {}", f.rule_id, f.rule_name, first));
                }
            }
        }
    }
    affected.sort();
    affected.dedup();

    let overall_risk = risk_level(analysis.level);
    let score = operations.iter().map(|o| o.score).max().unwrap_or(0);
    if recommendations.is_empty() {
        recommendations
            .push("No specific recommendations: this migration looks safe to deploy".into());
    }
    MigrationReport {
        file: file.to_string(),
        overall_risk,
        score,
        affected_tables: affected,
        index_rebuild_required: operations.iter().any(|o| o.index_rebuild),
        guard_required: operations.iter().any(|o| o.score >= 40),
        operations,
        warnings,
        recommendations,
        fk_impacts: Vec::new(),
        estimated_lock_seconds: lock_secs,
        requires_maintenance_window: overall_risk >= RiskLevel::High,
        analyzed_at: Utc::now().to_rfc3339(),
        pg_version,
        guard_decisions: Vec::new(),
    }
}

/// Fix suggestions for the `fix` command and CI comments: one per rule and table.
pub fn fixes(analysis: &Analysis) -> Vec<FixSuggestion> {
    let mut seen = HashSet::new();
    let mut out: Vec<FixSuggestion> = analysis
        .findings()
        .filter(|f| seen.insert((f.rule_id, f.table.clone())))
        .map(|f| FixSuggestion {
            rule_id: f.rule_id.to_string(),
            title: f.message.clone(),
            explanation: f.why.to_string(),
            fixed_sql: None,
            migration_steps: if f.fix.is_empty() {
                None
            } else {
                Some(f.fix.lines().map(str::to_string).collect())
            },
            severity: match f.level {
                Level::Critical | Level::High => FixSeverity::Blocking,
                Level::Medium => FixSeverity::Warning,
                Level::Low => FixSeverity::Info,
            },
            docs_url: Some(format!(
                "https://github.com/Keystones-Lab/Schema-risk/blob/main/docs/RULES.md#{}",
                f.rule_id.to_ascii_lowercase()
            )),
            // `apply_fixes` can add CONCURRENTLY to plain CREATE INDEX statements.
            auto_fixable: f.rule_id == "SR008",
        })
        .collect();
    out.sort_by(|a, b| b.severity.cmp(&a.severity));
    out
}

fn one_line(sql: &str, max: usize) -> String {
    let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > max {
        format!("{}...", flat.chars().take(max).collect::<String>())
    } else {
        flat
    }
}
