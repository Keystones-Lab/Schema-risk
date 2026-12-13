//! The analyzer must agree with `corpus/locks.tsv`, the file of lock and
//! rewrite behaviour measured on a real server (`scripts/check-locks.sh`
//! checks the same file against Postgres).

use sr_postgres::{Analyzer, LockMode, Options};
use std::path::PathBuf;

fn corpus(file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn analyzer_matches_measured_locks_and_rewrites() {
    let setup = corpus("setup.sql");
    let mut failures = Vec::new();
    let mut checked = 0;

    for line in corpus("locks.tsv").lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.splitn(5, '\t').collect();
        let [table, lock, rewrite, min_pg, stmt] = cols[..] else {
            panic!("bad line in locks.tsv: {line}");
        };
        let want_lock =
            LockMode::from_pg_name(lock).unwrap_or_else(|| panic!("unknown lock {lock}"));
        let want_rewrite = rewrite == "yes";
        let pg_version: u32 = min_pg.parse::<u32>().unwrap().max(16);

        let mut analyzer = Analyzer::new(Options {
            pg_version,
            ..Options::default()
        });
        analyzer.load_schema(&setup).unwrap();
        let analysis = analyzer.analyze(stmt).unwrap();

        let got_lock = analysis
            .statements
            .iter()
            .flat_map(|s| s.locks.iter())
            .filter(|l| l.table == table)
            .map(|l| l.mode)
            .max();
        let got_rewrite = analysis
            .statements
            .iter()
            .any(|s| s.rewrites.iter().any(|t| t == table));

        checked += 1;
        if got_lock != Some(want_lock) || got_rewrite != want_rewrite {
            failures.push(format!(
                "{stmt}\n    {table}: expected {want_lock:?} rewrite={want_rewrite}, got {got_lock:?} rewrite={got_rewrite}"
            ));
        }
    }

    assert!(checked > 40, "only {checked} lines read");
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
