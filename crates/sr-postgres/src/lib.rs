//! # sr-postgres
//!
//! PostgreSQL migration analysis built on **libpg_query**, the parser taken
//! out of the PostgreSQL source tree. Every statement is parsed exactly as
//! Postgres 18 parses it.
//!
//! The crate answers three questions for each statement of a migration:
//!
//! 1. **Which lock does it take, on which table?** ([`locks`])
//! 2. **Does it rewrite the table?** ([`sqltype`] for type changes, [`analyze`] for the rest)
//! 3. **Is that dangerous here?** ([`rules`]), which depends on what the
//!    schema looked like *before* the statement ([`catalog`]) and on the
//!    session state: an open transaction, a `lock_timeout`.
//!
//! The lock and rewrite claims are not written from memory. Each one is
//! listed in `corpus/locks.tsv` and checked two ways: a Rust test checks this
//! crate against the file, and `scripts/check-locks.sh` checks the file
//! against a real Postgres server.
//!
//! ```
//! use sr_postgres::{Analyzer, Level, Options};
//!
//! let mut analyzer = Analyzer::new(Options::default());
//! analyzer.load_schema("CREATE TABLE users (id int PRIMARY KEY, name text);").unwrap();
//!
//! let analysis = analyzer.analyze("ALTER TABLE users ALTER COLUMN id TYPE text;").unwrap();
//! assert_eq!(analysis.level, Level::High);
//! assert_eq!(analysis.statements[0].rewrites, vec!["users".to_string()]);
//! ```

pub mod analyze;
pub mod catalog;
pub mod locks;
pub mod rules;
pub mod sqltype;

pub use analyze::{Analysis, Analyzer, Finding, Level, Options, StatementReport, TableLock};
pub use locks::LockMode;
pub use rules::{Rule, RULES};
