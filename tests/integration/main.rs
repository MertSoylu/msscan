//! Integration tests against the local lab (`lab/`). msscan never scans
//! anything but 127.0.0.1 here.
//!
//! Every check has a test proving it finds the planted bug on the
//! vulnerable app and a test proving it stays silent on the safe twin.

mod cli;
mod common;
mod exposed;
mod headers;
mod preflight;
mod redirect;
mod sqli;
mod vibe;
mod xss;
mod zero_false_positives;
