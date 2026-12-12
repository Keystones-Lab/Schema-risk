//! Regression corpus: `corpus/cases/*.sql`.
//!
//! Each case states, in header comments, what a *correct* tool must report:
//!
//!   -- @expect-min: high        reported risk must be at least this level
//!   -- @expect-max: low         reported risk must be at most this level
//!   -- @status: pass            the tool gets this right today: must keep passing
//!   -- @status: known-gap       the tool gets this wrong today: tracked, not hidden
//!   -- @pg-error: true          real Postgres rejects this SQL (checked in CI)
//!
//! A `known-gap` case that starts passing fails this test on purpose, so the
//! fix gets recorded by flipping its status to `pass`. That way the list of
//! gaps in the README can never silently drift from reality.

use schema_risk::{engine::RiskEngine, types::RiskLevel};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

struct Case {
    name: String,
    sql: String,
    expect_min: Option<RiskLevel>,
    expect_max: Option<RiskLevel>,
    known_gap: bool,
}

fn parse_level(s: &str) -> RiskLevel {
    match s.trim().to_ascii_lowercase().as_str() {
        "low" => RiskLevel::Low,
        "medium" => RiskLevel::Medium,
        "high" => RiskLevel::High,
        "critical" => RiskLevel::Critical,
        other => panic!("unknown risk level in corpus header: {other}"),
    }
}

fn load_cases() -> Vec<Case> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/cases");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read corpus at {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    paths.sort();

    paths
        .into_iter()
        .map(|path| {
            let sql = fs::read_to_string(&path).unwrap();
            let mut case = Case {
                name: path.file_stem().unwrap().to_string_lossy().into_owned(),
                sql: sql.clone(),
                expect_min: None,
                expect_max: None,
                known_gap: false,
            };
            let mut status = None;
            for line in sql.lines() {
                let Some(rest) = line.trim().strip_prefix("-- @") else {
                    continue;
                };
                let (key, value) = rest.split_once(':').unwrap_or((rest, ""));
                match key.trim() {
                    "expect-min" => case.expect_min = Some(parse_level(value)),
                    "expect-max" => case.expect_max = Some(parse_level(value)),
                    "status" => status = Some(value.trim().to_string()),
                    _ => {}
                }
            }
            match status.as_deref() {
                Some("pass") => {}
                Some("known-gap") => case.known_gap = true,
                other => panic!(
                    "{}: @status must be pass or known-gap, got {other:?}",
                    case.name
                ),
            }
            assert!(
                case.expect_min.is_some() || case.expect_max.is_some(),
                "{}: needs @expect-min or @expect-max",
                case.name
            );
            case
        })
        .collect()
}

#[test]
fn corpus_cases_match_their_declared_status() {
    let cases = load_cases();
    assert!(!cases.is_empty(), "corpus is empty");

    let mut problems = Vec::new();
    let mut gaps = 0;
    // Every case runs against corpus/setup.sql, the same schema
    // scripts/check-corpus.sh loads into real Postgres.
    let setup = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/setup.sql"),
    )
    .unwrap();
    let engine = RiskEngine::new(HashMap::new()).with_schema(vec![setup]);

    for case in &cases {
        let report = engine.analyze_sql(&case.name, &case.sql);
        let got = report.overall_risk;

        let correct = case.expect_min.is_none_or(|min| got >= min)
            && case.expect_max.is_none_or(|max| got <= max);

        let expected = match (case.expect_min, case.expect_max) {
            (Some(min), None) => format!(">= {min}"),
            (None, Some(max)) => format!("<= {max}"),
            (Some(min), Some(max)) => format!("{min}..{max}"),
            (None, None) => unreachable!(),
        };
        println!(
            "{:<34} expected {:<10} got {:<8} {}",
            case.name,
            expected,
            got.to_string(),
            match (correct, case.known_gap) {
                (true, false) => "ok",
                (false, true) => "known gap",
                (true, true) => "FIXED: change @status to pass",
                (false, false) => "REGRESSION",
            }
        );

        match (correct, case.known_gap) {
            (false, false) => problems.push(format!(
                "{}: regression, expected {expected} but got {got}",
                case.name
            )),
            (true, true) => problems.push(format!(
                "{}: now correct (got {got}). Change its @status to pass.",
                case.name
            )),
            (false, true) => gaps += 1,
            (true, false) => {}
        }
    }

    println!("\n{} cases, {} known gaps", cases.len(), gaps);
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
