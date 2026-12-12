//! msscan — evidence-first web application security scanner.
//!
//! msscan reports a vulnerability only after it has harmlessly triggered it
//! and observed the effect. Every finding carries the evidence, a
//! copy-paste `curl` command and a confidence level.
//!
//! **Only scan systems you own or are explicitly authorized to test.**

pub mod browser;
pub mod checks;
pub mod cli;
pub mod config;
pub mod crawl;
pub mod engine;
pub mod events;
pub mod finding;
pub mod http;
pub mod report;
pub mod scope;
pub mod sitemap;
pub mod tui;
pub mod util;

pub use config::ScanConfig;
pub use engine::Scanner;
pub use finding::{Category, Confidence, Finding, Severity};
pub use report::ScanReport;
